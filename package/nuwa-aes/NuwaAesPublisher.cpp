/*
 * nuwa: publish an IOAESAccelerator for the prelinked AppleImage4.
 *
 * AppleImage4's start() waits (no timeout) for an instance of IOAESAccelerator and checks
 * its class before its nonce manager proceeds; with no instance the boot stops there. The
 * original class lives in the prelinked IOCryptoAcceleratorFamily kext, whose symbols are
 * stripped from the donor kernelcache, so the driver's static bindings
 * (scripts/data/native-aes-original-bindings.S) cannot address it on this build.
 *
 * Instead this publisher takes the class from the runtime by name, makes an instance with
 * the class's own metaclass, and replaces only the two performAES vtable slots with
 * software AES-CBC. getMetaClass and every other method stay original. This is the same
 * shape the pandora (data-a-live2) board uses; the AES body below is the same software
 * path (per-device stand-in for hardware key selectors, since no Apple AES engine exists
 * on this SoC).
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

#define AES_SIZE            0x120
#define AES_VTABLE_SLOTS    181
#define AES_SLOT_NAME       168
#define AES_SLOT_PERFORM    169
#define AES_SLOT_PERFORM_MD 170

static uintptr_t nuwa_aes_vtable[2 + AES_VTABLE_SLOTS];
static volatile uint32_t nuwa_aes_calls;
static volatile uint32_t nuwa_aes_published;

/* nuwa_aes=0 off; 1 publish; 2 panic with the reason when publication fails; 3 also panic
 * right after a successful publication (bring-up). */
static int nuwa_aes_mode = 1;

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
uint64_t nuwa_aes_chip_id = 0x4e55574100000001ULL;	/* overwritten from /chosen/unique-chip-id */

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

static const OSMetaClass *
nuwa_aes_meta(void)
{
	const OSSymbol *name = OSSymbol::withCString("IOAESAccelerator");
	const OSMetaClass *meta = name ? OSMetaClass::getMetaClassWithName(name) : NULL;
	OSSafeReleaseNULL(name);
	return meta;
}

static void
nuwa_aes_publish(IOService *parent)
{
	const OSMetaClass *meta = nuwa_aes_meta();
	OSObject *obj;
	IOService *aes;
	const char *why = NULL;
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
		if (nuwa_aes_mode >= 2 && meta) {
			panic("NUWA AES: %s", why);
		}
		return;
	}
	aes->setName("nuwa-aes");
	aes->registerService(kIOServiceSynchronous);
	nuwa_aes_published = 1;
	printf("NUWA AES: IOAESAccelerator published (software AES-CBC)\n");
	if (nuwa_aes_mode >= 3) {
		panic("NUWA AES: published %p under %s", aes, parent->getName());
	}
}

static void
nuwa_aes_thread(void *arg, wait_result_t result)
{
	(void)arg;
	(void)result;
	const OSMetaClass *meta = NULL;
	/* The prelinked IOCryptoAcceleratorFamily arrives with AppleImage4, so wait for it. */
	for (int i = 0; i < 300 && !(meta = nuwa_aes_meta()); i++) {
		IOSleep(100);
	}
	IOService *platform = IOService::getPlatform();
	if (!platform) {
		platform = IOService::getServiceRoot();
	}
	nuwa_aes_publish(platform);
}

extern "C" void
nuwa_aes_start(void)
{
	(void)PE_parse_boot_argn("nuwa_aes", &nuwa_aes_mode, sizeof(nuwa_aes_mode));
	if (!nuwa_aes_mode) {
		return;
	}
	printf("NUWA AES: publisher started (mode %d)\n", nuwa_aes_mode);
	thread_t thread;
	if (kernel_thread_start(nuwa_aes_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}
