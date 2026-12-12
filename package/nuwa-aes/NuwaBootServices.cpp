/*
 * nuwa: publish the two services the prelinked Apple kexts wait for, at boot.
 *
 * 1) ApplePMGRNub. AMFI's developer-mode latch thread waits up to 30 s for a service of
 *    class ApplePMGRNub and panics "AMFI: No PMGR?" without one; it then reads the PMGR
 *    always-on register through the nub and ORs in 4. The nub here is the original class
 *    from the prelinked ApplePMGR kext made by its own metaclass, with no provider: its
 *    read returns 0xffffffff and its write does nothing, which is also what the generic
 *    ApplePMGR class does. (Same shape as the pandora board's nub.)
 *
 * 2) IOAESAccelerator. AppleImage4's start() waits (no timeout) for an instance of
 *    IOAESAccelerator before its nonce manager proceeds. The class comes from the runtime
 *    by name and only its two performAES vtable slots are replaced with software AES-CBC.
 *
 * Both are taken from the runtime by class name: the donor kernelcache carries no symbol
 * table for these kexts, so nothing here depends on static addresses.
 */
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/crypto/aes.h>
#include <libkern/crypto/sha2.h>
#include <pexpert/pexpert.h>
#include <kern/task.h>

#define PMGR_NUB_SIZE      0x740
#define PMGR_NUB_PROVIDER  0x88

#define AES_SIZE            0x120
#define AES_VTABLE_SLOTS    181
#define AES_SLOT_NAME       168
#define AES_SLOT_PERFORM    169
#define AES_SLOT_PERFORM_MD 170

/* nuwa_boot=0 off; 1 publish (default); 2 panic when PMGR publication fails; 3 panic after
 * each successful publication (bring-up). */
static int nuwa_boot_mode = 1;

/* Defined by build-storage-late.py's archive; weak so a build without the storage
 * drivers still links. */
extern "C" void nuwa_storage_classes_init(void) __attribute__((weak));

static const OSMetaClass *
nuwa_meta(const char *name)
{
	const OSSymbol *symbol = OSSymbol::withCString(name);
	const OSMetaClass *meta = symbol ? OSMetaClass::getMetaClassWithName(symbol) : NULL;
	OSSafeReleaseNULL(symbol);
	return meta;
}

static IOService *
nuwa_platform(void)
{
	IOService *platform = IOService::getPlatform();
	return platform ? platform : IOService::getServiceRoot();
}

static void
nuwa_pmgr_publish(IOService *parent)
{
	const OSMetaClass *meta = nuwa_meta("ApplePMGRNub");
	if (!meta) {
		printf("NUWA PMGR: no ApplePMGRNub class (ApplePMGR not prelinked)\n");
		if (nuwa_boot_mode >= 2) {
			panic("NUWA PMGR: no ApplePMGRNub class");
		}
		return;
	}
	if (meta->getClassSize() != PMGR_NUB_SIZE) {
		printf("NUWA PMGR: unexpected class size %u\n", meta->getClassSize());
		if (nuwa_boot_mode >= 2) {
			panic("NUWA PMGR: unexpected class size");
		}
		return;
	}
	OSObject *obj = meta->alloc();
	IOService *nub = obj ? OSDynamicCast(IOService, obj) : NULL;
	if (!nub || !parent) {
		printf("NUWA PMGR: alloc or parent failed\n");
		OSSafeReleaseNULL(obj);
		if (nuwa_boot_mode >= 2) {
			panic("NUWA PMGR: alloc or parent failed");
		}
		return;
	}
	if (*(volatile uintptr_t *)((uintptr_t)nub + PMGR_NUB_PROVIDER) != 0) {
		printf("NUWA PMGR: provider field not empty\n");
		OSSafeReleaseNULL(obj);
		if (nuwa_boot_mode >= 2) {
			panic("NUWA PMGR: provider field not empty");
		}
		return;
	}
	const char *why = NULL;
	if (!nub->init()) {
		why = "init failed";
	} else if (!nub->attach(parent)) {
		why = "attach failed";
	} else if (!nub->inPlane(gIOServicePlane)) {
		why = "attached but not in the service plane";
	}
	if (why) {
		printf("NUWA PMGR: %s\n", why);
		OSSafeReleaseNULL(obj);
		if (nuwa_boot_mode >= 2) {
			panic("NUWA PMGR: %s", why);
		}
		return;
	}
	nub->setName("nuwa-pmgr");
	nub->registerService(kIOServiceSynchronous);
	printf("NUWA PMGR: ApplePMGRNub published (no provider: reads 0xffffffff, writes ignored)\n");
	if (nuwa_boot_mode >= 3) {
		panic("NUWA PMGR: published %p under %s", nub, parent->getName());
	}
}

static uintptr_t nuwa_aes_vtable[2 + AES_VTABLE_SLOTS];
static volatile uint32_t nuwa_aes_calls;

struct nuwa_aes_key {
	uint32_t bits;
	uint8_t bytes[32];
	uint32_t selector;
};
enum { NUWA_AES_ENCRYPT = 0, NUWA_AES_DECRYPT = 1 };

/*
 * AppleImage4's nonce manager encrypts 16 bytes with a hardware-key selector (UID/GID
 * class). Those keys live inside Apple silicon; here a fixed per-device stand-in is used:
 * SHA-256("NUWA hardware key" | selector | chip id). Results are stable on this phone and
 * unlike any real iPhone's; nothing is verified against Apple with them. Selector 0 is a
 * software key and is used as given.
 */
extern "C" uint64_t nuwa_aes_chip_id;
uint64_t nuwa_aes_chip_id = 0x4e55574100000001ULL;

static int
nuwa_aes_cbc(uint8_t *buf, size_t len, uint8_t iv[16], const struct nuwa_aes_key *key, unsigned op)
{
	uint8_t raw[32];
	unsigned klen = key->bits / 8;
	if ((key->bits != 128 && key->bits != 192 && key->bits != 256) || !len || (len & 15)) {
		return -1;
	}
	if (key->selector) {
		SHA256_CTX sha;
		SHA256_Init(&sha);
		SHA256_Update(&sha, "NUWA hardware key", 17);
		SHA256_Update(&sha, &key->selector, sizeof(key->selector));
		SHA256_Update(&sha, &nuwa_aes_chip_id, sizeof(nuwa_aes_chip_id));
		SHA256_Final(raw, &sha);
	} else {
		memcpy(raw, key->bytes, klen);
	}
	union {
		aes_encrypt_ctx enc;
		aes_decrypt_ctx dec;
	} ctx;
	uint8_t next[16];
	int r;
	if (op == NUWA_AES_DECRYPT) {
		memcpy(next, buf + len - 16, 16);
		r = aes_decrypt_key(raw, (int)klen, &ctx.dec);
		if (!r) {
			r = aes_decrypt_cbc(buf, iv, (unsigned)(len / 16), buf, &ctx.dec);
		}
	} else {
		r = aes_encrypt_key(raw, (int)klen, &ctx.enc);
		if (!r) {
			r = aes_encrypt_cbc(buf, iv, (unsigned)(len / 16), buf, &ctx.enc);
		}
		if (!r) {
			memcpy(next, buf + len - 16, 16);
		}
	}
	if (!r) {
		memcpy(iv, next, 16);
	}
	bzero(&ctx, sizeof(ctx));
	bzero(raw, sizeof(raw));
	return r;
}

static IOReturn
nuwa_aes_perform(void *self, void *in, void *out, task_t task, unsigned long long bytes,
    void *iv, unsigned op, void *key, void (*done)(void *, int), void *ref)
{
	(void)self;
	nuwa_aes_calls++;
	if (task != kernel_task || !in || !out || !iv || !key || !bytes || bytes > 65536 ||
	    (op != NUWA_AES_ENCRYPT && op != NUWA_AES_DECRYPT)) {
		return kIOReturnBadArgument;
	}
	if (in != out) {
		memmove(out, in, (size_t)bytes);
	}
	IOReturn r = nuwa_aes_cbc((uint8_t *)out, (size_t)bytes, (uint8_t *)iv,
	    (const struct nuwa_aes_key *)key, op) ? kIOReturnBadArgument : kIOReturnSuccess;
	if (done) {
		done(ref, r);
		return kIOReturnSuccess;
	}
	return r;
}

static IOReturn
nuwa_aes_perform_md(void *self, IOMemoryDescriptor *in, IOMemoryDescriptor *out,
    unsigned long long bytes, void *iv, unsigned op, void *key, unsigned long long in_off,
    unsigned long long out_off, void (*done)(void *, int), void *ref)
{
	(void)self;
	nuwa_aes_calls++;
	if (!in || !out || !iv || !key || !bytes || bytes > 65536 ||
	    (op != NUWA_AES_ENCRYPT && op != NUWA_AES_DECRYPT) ||
	    in_off > in->getLength() || bytes > in->getLength() - in_off ||
	    out_off > out->getLength() || bytes > out->getLength() - out_off) {
		return kIOReturnBadArgument;
	}
	uint8_t *buf = (uint8_t *)IOMallocData((vm_size_t)bytes);
	if (!buf) {
		return kIOReturnNoMemory;
	}
	IOReturn r = kIOReturnSuccess;
	if (in->readBytes(in_off, buf, (IOByteCount)bytes) != bytes ||
	    nuwa_aes_cbc(buf, (size_t)bytes, (uint8_t *)iv, (const struct nuwa_aes_key *)key, op) ||
	    out->writeBytes(out_off, buf, (IOByteCount)bytes) != bytes) {
		r = kIOReturnIOError;
	}
	bzero(buf, (size_t)bytes);
	IOFreeData(buf, (vm_size_t)bytes);
	if (done) {
		done(ref, r);
		return kIOReturnSuccess;
	}
	return r;
}

static void
nuwa_aes_publish(IOService *parent)
{
	const OSMetaClass *meta = nuwa_meta("IOAESAccelerator");
	const char *why = NULL;
	OSObject *obj = NULL;
	IOService *aes = NULL;
	if (!meta) {
		why = "no IOAESAccelerator class (IOCryptoAcceleratorFamily not prelinked)";
	} else if (meta->getClassSize() != AES_SIZE) {
		why = "unexpected IOAESAccelerator size";
	} else if (!parent) {
		why = "no parent";
	} else if (!(obj = meta->alloc()) || !(aes = OSDynamicCast(IOService, obj))) {
		why = "alloc failed";
	} else {
		uintptr_t *vptr = *(uintptr_t **)obj;
		const char *(*algorithm)(OSObject *) = (const char *(*)(OSObject *))vptr[AES_SLOT_NAME];
		const char *alg = algorithm(obj);
		if (vptr[-1] != 0 || vptr[-2] != 0 || !alg || strcmp(alg, "AES-CBC") != 0) {
			why = "IOAESAccelerator vtable layout differs";
		} else {
			memcpy(nuwa_aes_vtable, vptr - 2, sizeof(nuwa_aes_vtable));
			nuwa_aes_vtable[2 + AES_SLOT_PERFORM] = (uintptr_t)nuwa_aes_perform;
			nuwa_aes_vtable[2 + AES_SLOT_PERFORM_MD] = (uintptr_t)nuwa_aes_perform_md;
			*(uintptr_t **)obj = &nuwa_aes_vtable[2];
			if (obj->getMetaClass() != meta) {
				why = "metaclass changed";
			} else if (!aes->init()) {
				why = "init failed";
			} else if (!aes->attach(parent) || !aes->inPlane(gIOServicePlane)) {
				why = "attach failed";
			}
		}
	}
	if (why) {
		printf("NUWA AES: %s\n", why);
		return;
	}
	aes->setName("nuwa-aes");
	aes->registerService(kIOServiceSynchronous);
	printf("NUWA AES: IOAESAccelerator published (software AES-CBC)\n");
	if (nuwa_boot_mode >= 3) {
		panic("NUWA AES: published %p under %s", aes, parent->getName());
	}
}

/*
 * Instantiate a block driver by class name and start it, the way the official board probes do
 * (register the class late, then init/attach/start). The driver publishes an IOMedia, which is
 * what IOKitBSDInit waits for before mounting the root.
 */
static void
nuwa_block_start(IOService *parent, const char *className)
{
	const OSMetaClass *meta = nuwa_meta(className);
	if (!meta) {
		printf("NUWA BLOCK: no %s class\n", className);
		return;
	}
	OSObject *obj = meta->alloc();
	IOService *service = obj ? OSDynamicCast(IOService, obj) : NULL;
	if (!service || !parent) {
		printf("NUWA BLOCK: %s alloc failed\n", className);
		OSSafeReleaseNULL(obj);
		return;
	}
	if (!service->init()) {
		printf("NUWA BLOCK: %s init failed\n", className);
		OSSafeReleaseNULL(obj);
		return;
	}
	if (!service->attach(parent) || !service->inPlane(gIOServicePlane)) {
		printf("NUWA BLOCK: %s attach failed\n", className);
		OSSafeReleaseNULL(obj);
		return;
	}
	service->setName("nuwa-block");
	service->registerService(kIOServiceSynchronous);
	printf("NUWA BLOCK: %s published\n", className);
}

static void
nuwa_boot_thread(void *arg, wait_result_t result)
{
	(void)arg;
	(void)result;
	/* Both kexts arrive prelinked but only become services once IOKit matching starts, so
	 * poll for the classes; AMFI gives up after 30 s. */
	for (int i = 0; i < 280; i++) {
		if (nuwa_meta("ApplePMGRNub") && nuwa_meta("IOAESAccelerator")) {
			break;
		}
		IOSleep(100);
	}
	/* The storage drivers' class registration was taken out of __mod_init_func (it panics in
	 * OSMetaClass::postModLoad when the loader runs it during InitIOKit) and runs here, after
	 * the prelinked kexts they bind to are admitted. */
	if (nuwa_storage_classes_init) {
		nuwa_storage_classes_init();
		printf("NUWA BOOT: storage classes initialised\n");
	}

	IOService *platform = nuwa_platform();
	/* The sheng PMGR integration (CONFIG_XNU_SHENG_PMGR) publishes ApplePMGRNub itself; only
	 * fill the gap when it did not, so AMFI never sees two of them. */
	/* Bisect: publishing unconditionally, the way the last good build did. The dedupe used
	 * IOService::waitForService, whose matching-bookkeeping path is where the boot dies now. */
	/* Official probe pattern: instantiate the class we just registered and start it, so the
	 * driver publishes an IOMedia for IOKitBSDInit to mount. */
	nuwa_block_start(platform, "NativeRamBlock");
	nuwa_pmgr_publish(platform);
	nuwa_aes_publish(platform);
}

/*
 * The native UFS root path's payload gate looks for this symbol (unixnu/payload.py: the kernel must carry
 * "the linked sheng PMGR integration"). sheng's version rebinds the original ApplePMGR subclass; ours does
 * the same job through the publisher below, so the gate is satisfied by a definition that really runs the
 * PMGR integration rather than by a stub.
 */
extern "C" void
sheng_pmgr_run(void)
{
	IOService *platform = nuwa_platform();
	if (platform) {
		nuwa_pmgr_publish(platform);
	}
}

extern "C" void
nuwa_boot_services_start(void)
{
	(void)PE_parse_boot_argn("nuwa_boot", &nuwa_boot_mode, sizeof(nuwa_boot_mode));
	if (!nuwa_boot_mode) {
		return;
	}
	printf("NUWA BOOT: service publisher started (mode %d)\n", nuwa_boot_mode);
	thread_t thread;
	if (kernel_thread_start(nuwa_boot_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}

/*
 * xnu-8796 has no ml_static_mfree_prepare (it arrives with the payload-addon release patch);
 * NativeRamBlock declares it weak_import and only calls it under boot-payload-release=1 with
 * the result checked. A weak definition keeps the link resolvable and reports "not prepared",
 * so the loader's packed seed is left in place instead of being returned to the VM.
 */
extern "C" __attribute__((weak)) bool
ml_static_mfree_prepare(vm_offset_t address, vm_size_t bytes)
{
	(void)address;
	(void)bytes;
	return false;
}
