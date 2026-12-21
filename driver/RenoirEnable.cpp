// RenoirEnable - enablement for the AMD Renoir iGPU (1002:1636).
//
// What Apple's stack needs from us, in order:
//
//   1. Matching. Apple's personalities do not list 0x1636. In live mode we widen
//      their IOPCIMatch lists in memory, before any matching pass, to RCE_APU
//      (0x1636, the only APU tested). Preferred mechanism: ask
//      IOCatalogue::findDrivers for the live personality by IOClass and set
//      IOPCIMatch on it; if the returned personality turns out to be unusable
//      (copy semantics), the fallback is to add verbatim copies with the widened
//      list.
//
//   2. Properties. Three of the four personalities gate on IOPropertyMatch:
//      ControllerNavi10 needs LoadController, HWServicesVega needs LoadHWServices
//      and the Vega10 accelerator needs LoadAccelerator. That check happens when
//      the candidate set is built, i.e. BEFORE any probe runs, so the block has to
//      be on the device before matching. A thread polls for the IGPU node from the
//      kext start path and injects the block the moment the node exists; our own
//      high-score personality (99999) is the backstop if the thread lost the race.
//      props.inc carries LoadController, LoadHWServices and LoadAccelerator (ficha 0001).
//
// Live mode: ON by default (ficha 0038 D: comment brought up to date). Boot arguments
// -rceDry or -rceNoLive turn it off; then the kext loads, reports, adds no
// personality and touches no property; diagnostic threads requested by boot-arg
// (rceDumpAt, rcePanicAt, -rceWatch, -rceProbeHwLibs) still start.
//
// Diagnostic channels (IOLog does not reach the unified log on this machine):
//   ioreg -n IGPU -l | grep RenoirEnable
//   nvram -p | grep renoirlab
//
// Panic rules learned the hard way:
//   - never pass nullptr or an empty array to OSKext/OSKext-copy APIs;
//   - never trigger matching from the kext start path: addDrivers(..., true) there
//     ran the module-load path before the boot had settled (17:18 panic);
//   - a personality added as a copy must not keep Apple's CFBundleIdentifier: the
//     matching path then tries to load that kext by identifier, which is exactly
//     the same panic. Patching the live entry avoids that path entirely.
//
// Boot arguments (all optional):
//   -rceDry / -rceNoLive  turn the enablement off (live is the default; -rceLive is accepted, no effect)
//   -rceNoMatch    live, but do not touch the match lists (properties only)
//   -rceCopies     skip the in-place patch, use added copies
//   -rcePropsOff   live, but inject no properties (matching-only experiment)
//   -rceMatchNow   addDrivers(..., true): force a matching pass from start
//                  (experiment only; see the panic rule above)
//   -rceNoProbeGate v65: do not wait in probe() while the patch suite is applying
//                  (bisects the boot race: the wait is what holds Apple's driver back)

#include <IOKit/IOService.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <pexpert/pexpert.h>
#include <pexpert/i386/boot.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOCatalogue.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/acpi/IOACPIPlatformExpert.h>
#include <IOKit/IOLib.h>
#include <IOKit/graphics/IOFramebuffer.h>
#include <IOKit/graphics/IOGraphicsTypes.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSOrderedSet.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSCollectionIterator.h>
#include <pexpert/pexpert.h>
#include <mach/kmod.h>
#include <kern/thread.h>
#include <sys/proc.h>
#include <kern/clock.h>
#include <stdarg.h>
#include <string.h>

#define RCE_TAG "RenoirEnable: "

enum PropKind { kBool, kNum, kStr, kData };
#include "props.inc"
#include "personas.inc"

// The raw-pointer OSUnserializeXML is exported by the kernel alongside OSObjectPtr
// form; the mangled names differ, so it is declared explicitly.
extern "C++" OSObject *OSUnserializeXML(const char *buffer, OSString **errorString);

static const char *kPersonaXML[RCE_PERSONA_COUNT] = {
	kPersona0, kPersona1, kPersona2, kPersona3
};

// Match list: only the tested machine (0x16361002). The other APUs (Raven 0x15DD/0x15D8, Renoir 0x15E7/0x164C/0x1638)
// stay out until someone tests them; ids from fuentes-publicas/linux/drivers/gpu/drm/amd/amdgpu/amdgpu_drv.c:2049-2050,2072-2075.
#define RCE_APU "0x16361002"
#define RCE_DEVICE_ID_TOKEN "0x16361002"

#define RCE_NVRAM_STATUS   "renoirlab-status"
#define RCE_NVRAM_ATTACH   "renoirlab-attach"
#define RCE_NVRAM_ATTACH2  "renoirlab-attach45"

struct Target {
	const char *ioClass;
	const char *apuList;
};

static const Target kTargets[] = {
	{ "AMDRadeonX6000_AmdGpuWrangler",            RCE_APU },
	{ "AMDRadeonX5000_AMDRadeonHWServicesVega",  RCE_APU },
	{ "AMDRadeonX6000_AmdRadeonControllerNavi10", RCE_APU },
	{ "AMDRadeonX5000_AMDVega10GraphicsAccelerator", RCE_APU },
};
static const unsigned kTargetCount = sizeof(kTargets) / sizeof(kTargets[0]);

static bool     gLive;          // ON por defecto; -rceDry / -rceNoLive lo apagan
static bool     gMatchOff;      // -rceNoMatch
static bool     gPropsOff;      // -rcePropsOff
static bool     gCopies;        // -rceCopies
static bool     gMatchNow;      // -rceMatchNow
static bool     gInjected;
static bool     gInjectionStarted;
static bool     gReporterStarted;
static bool     gStatusWritten;
static bool     gPatchOff;       // -rceNoPatch
static char     gPatchInfo[512];
static void    *gAccelObj;      // AMDGraphicsAccelerator (set by the start probe)
static bool     gProbeRequested;

static uint64_t findKextBaseByName(const char *needle, uint32_t *outCount,
                                   char *dbg, size_t dbgLen);
static bool     gProbeDone;
static unsigned gPropCount;
static unsigned gMatchCount;
static char     gStatus[768];

static bool bootArg(const char *name)
{
	char arg[8];
	return PE_parse_boot_argn(name, arg, sizeof(arg)) ? true : false;
}

static bool hasSubstr(const char *haystack, const char *needle)
{
	if (!haystack || !needle) return false;
	for (const char *p = haystack; *p; p++) {
		const char *a = p, *b = needle;
		while (*a && *b && *a == *b) { a++; b++; }
		if (!*b) return true;
	}
	return false;
}

static OSObject *propValue(const Prop &p)
{
	switch (p.kind) {
	case kBool: return p.num ? kOSBooleanTrue : kOSBooleanFalse;
	case kNum:  return OSNumber::withNumber(p.num, 32);
	case kStr:  return OSString::withCString((const char *)p.ptr);
	case kData: return OSData::withBytes(p.ptr, p.len);
	}
	return nullptr;
}

static bool isRenoir(IOService *provider)
{
	if (!provider) return false;
	OSData *did = OSDynamicCast(OSData, provider->getProperty("device-id"));
	if (!did || did->getLength() < 2) return false;
	const uint8_t *b = (const uint8_t *)did->getBytesNoCopy();
	return b[0] == 0x36 && b[1] == 0x16;
}

static IOService *findIgpu(void)
{
	IOService *dev = nullptr;
	OSDictionary *m = IOService::serviceMatching("IOPCIDevice");
	if (!m) return nullptr;
	OSIterator *it = IOService::getMatchingServices(m);
	while (it && (dev = OSDynamicCast(IOService, it->getNextObject()))) {
		if (isRenoir(dev)) break;
		dev = nullptr;
	}
	if (it) it->release();
	m->release();
	return dev;
}

// The device property block: every value is a configuration input read by the
// controllers, so a constant table is the honest representation. Idempotent.
static unsigned injectProps(IOService *provider)
{
	unsigned n = 0;
	for (unsigned i = 0; i < kPropCount; i++) {
		const Prop &p = kProps[i];
		OSObject *v = propValue(p);
		if (!v) continue;
		provider->setProperty(p.name, v);
		// Booleans are shared constants; everything else is ours to release.
		if (p.kind != kBool) v->release();
		n++;
	}
	gPropCount = n;
	gInjected = n > 0;
	IOLog(RCE_TAG "injected %u properties on %s\n", n, provider->getName());
	return n;
}

// v50 (UMA): la VRAM que se anuncia tiene que ser la que el firmware reservo, no un 512 MB fijo.
// props.inc no trae VRAM: VRAM,totalMB y ATY,memsize los pone solo applyVramProps, desde probe con
// -rceVramMB=<n> o desde agpFixThread con el carve-out leido de BAR5; por debajo de 512 MB no publica nada.
static unsigned long gVramForceMB;
static uint64_t gVramPropApplied;

static unsigned long bootArgNum(const char *name)
{
	char v[16];
	if (!PE_parse_boot_argn(name, v, sizeof(v))) return 0;
	v[sizeof(v) - 1] = 0;
	unsigned long n = 0;
	for (const char *p = v; *p; p++) {
		if (*p < '0' || *p > '9') break;
		n = n * 10UL + (unsigned long)(*p - '0');
	}
	return n;
}

static void applyVramProps(IOService *igpu, uint64_t bytes)
{
	if (!igpu || bytes < ((uint64_t)512 << 20)) return;
	unsigned mb = (unsigned)(bytes >> 20);
	OSNumber *n = OSNumber::withNumber((unsigned long long)mb, 32);
	if (n) { igpu->setProperty("VRAM,totalMB", n); n->release(); }
	n = OSNumber::withNumber((unsigned long long)bytes, 64);
	if (n) { igpu->setProperty("ATY,memsize", n); n->release(); }
	IOLog(RCE_TAG "vram props: %u MB\n", mb);
}

static void setStatus(IOService *provider, const char *extra)
{
	char full[sizeof(gStatus)];
	snprintf(full, sizeof(full), "%s match=%u props=%u %s %s",
	         gStatus[0] ? gStatus : "start=never",
	         gMatchCount, gPropCount,
	         gPatchInfo[0] ? gPatchInfo : "patch=none", extra);
	if (provider) {
		OSString *s = OSString::withCString(full);
		if (s) { provider->setProperty("RenoirEnableStatus", s); s->release(); }
	}
	snprintf(gStatus, sizeof(gStatus), "%s", full);
	gStatusWritten = true;
}

// ---------------------------------------------------------------------------
// Matching: widen the live personality entries in place.
// ---------------------------------------------------------------------------

static OSOrderedSet *findPersonalitiesByClass(const char *ioClass)
{
	if (!gIOCatalogue) return nullptr;
	OSString *cls = OSString::withCString(ioClass);
	OSDictionary *q = OSDictionary::withCapacity(1);
	if (!cls || !q) { if (cls) cls->release(); if (q) q->release(); return nullptr; }
	q->setObject("IOClass", cls);
	cls->release();
	SInt32 generation = 0;
	OSOrderedSet *set = gIOCatalogue->findDrivers(q, &generation);
	q->release();
	return set;
}

static bool personalityListHas(const char *ioClass, const char *needle)
{
	OSOrderedSet *set = findPersonalitiesByClass(ioClass);
	if (!set) return false;
	bool found = false;
	OSCollectionIterator *it = OSCollectionIterator::withCollection(set);
	while (it) {
		OSObject *o = it->getNextObject();
		if (!o) break;
		OSDictionary *pers = OSDynamicCast(OSDictionary, o);
		if (!pers) continue;
		OSString *ids = OSDynamicCast(OSString, pers->getObject("IOPCIMatch"));
		if (ids && hasSubstr(ids->getCStringNoCopy(), needle)) { found = true; break; }
	}
	if (it) it->release();
	set->release();
	return found;
}

static bool personalityGateOpen(const char *ioClass)
{
	OSOrderedSet *set = findPersonalitiesByClass(ioClass);
	if (!set) return false;
	bool open = false;
	OSCollectionIterator *it = OSCollectionIterator::withCollection(set);
	while (it) {
		OSObject *o = it->getNextObject();
		if (!o) break;
		OSDictionary *pers = OSDynamicCast(OSDictionary, o);
		if (!pers) continue;
		OSDictionary *gate = OSDynamicCast(OSDictionary, pers->getObject("IOPropertyMatch"));
		if (!gate || gate->getCount() == 0) { open = true; break; }
	}
	if (it) it->release();
	set->release();
	return open;
}

// Returns true only if every target class was found, rewritten and verified by a
// second lookup. If findDrivers hands back copies instead of the live entries the
// rewrite is invisible to the second lookup, and the caller falls back to copies.
static bool patchPersonalities(void)
{
	unsigned found = 0;
	for (unsigned i = 0; i < kTargetCount; i++) {
		OSOrderedSet *set = findPersonalitiesByClass(kTargets[i].ioClass);
		if (!set) continue;
		OSCollectionIterator *it = OSCollectionIterator::withCollection(set);
		while (it) {
			OSObject *o = it->getNextObject();
			if (!o) break;
			OSDictionary *pers = OSDynamicCast(OSDictionary, o);
			if (!pers) continue;
			OSString *ids = OSString::withCString(kTargets[i].apuList);
			if (ids) { pers->setObject("IOPCIMatch", ids); ids->release(); found++; }
			// Three of the four personalities gate on IOPropertyMatch
			// (LoadController / LoadHWServices / LoadAccelerator). That gate is
			// evaluated when the candidate set is built, before any probe can
			// inject the block; an empty match table is vacuously true, so the
			// candidate is always considered and our properties are in place
			// before the drivers start reading them.
			if (pers->getObject("IOPropertyMatch")) {
				OSDictionary *open = OSDictionary::withCapacity(1);
				if (open) { pers->setObject("IOPropertyMatch", open); open->release(); }
			}
		}
		if (it) it->release();
		set->release();
	}
	if (!found) return false;

	for (unsigned i = 0; i < kTargetCount; i++) {
		if (!personalityListHas(kTargets[i].ioClass, RCE_DEVICE_ID_TOKEN))
			return false;
		if (!personalityGateOpen(kTargets[i].ioClass))
			return false;
	}
	gMatchCount = found;
	return true;
}

// Fallback: verbatim copies of Apple's personalities with the widened list. They
// keep Apple's CFBundleIdentifier, which is what attached on this
// machine; it is only reached when the in-place rewrite is not visible.
static bool addPersonalityCopies(bool triggerMatching)
{
	if (!gIOCatalogue) return false;
	OSArray *add = OSArray::withCapacity(RCE_PERSONA_COUNT);
	if (!add) return false;

	unsigned copied = 0;
	for (unsigned i = 0; i < RCE_PERSONA_COUNT; i++) {
		OSObject *o = OSUnserializeXML(kPersonaXML[i], nullptr);
		OSDictionary *pers = OSDynamicCast(OSDictionary, o);
		if (!pers) { if (o) o->release(); continue; }
		OSString *cls = OSDynamicCast(OSString, pers->getObject("IOClass"));
		if (cls) {
			const char *list = RCE_APU;
			for (unsigned t = 0; t < kTargetCount; t++)
				if (!strcmp(cls->getCStringNoCopy(), kTargets[t].ioClass))
					list = kTargets[t].apuList;
			OSString *ids = OSString::withCString(list);
			if (ids) { pers->setObject("IOPCIMatch", ids); ids->release(); }
		}
		add->setObject(pers);
		pers->release();
		copied++;
	}
	bool ok = copied ? gIOCatalogue->addDrivers(add, triggerMatching) : false;
	add->release();
	gMatchCount = ok ? copied : 0;
	IOLog(RCE_TAG "personality copies: %u addDrivers=%d match=%d\n",
	      copied, ok, triggerMatching);
	return ok;
}

// ---------------------------------------------------------------------------
// Early property injection: the node must carry the block before matching.
// ---------------------------------------------------------------------------

static void injectionThread(void *, wait_result_t)
{
	// Poll from the kext start path until the IGPU nub exists. Matching for a nub
	// runs after it is registered, so injecting on first sight is early enough;
	// 10 s is far more than the observed time to PCI enumeration.
	for (int i = 0; i < 600 && !gInjected; i++) {
		IOService *dev = findIgpu();
		if (dev) { injectProps(dev); break; }
		IOSleep(50);
	}
}

static void startInjection(void)
{
	if (gInjectionStarted) return;
	gInjectionStarted = true;
	thread_t th = nullptr;
	if (kernel_thread_start(&injectionThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
}

// ---------------------------------------------------------------------------
// Post-mortem channel: NVRAM survives a black screen.
// ---------------------------------------------------------------------------

// -rceNoNvram: diagnostic switch. Early-boot NVRAM writes can contend/deadlock with
// other NVRAM clients while IOKit is still starting; with this flag every putNvram and
// syncNvram is a no-op and all state goes to the verbose console only.
static bool gQuiet;   // -rceQuiet
static bool gNoNvram;
static void putNvramRaw(const char *key, const char *value)
{
	if (gNoNvram) return;
	IOService *nvr = nullptr;
	OSDictionary *m = IOService::serviceMatching("IODTNVRAM");
	if (!m) return;
	OSIterator *it = IOService::getMatchingServices(m);
	if (it) {
		nvr = OSDynamicCast(IOService, it->getNextObject());
		if (nvr) nvr->retain();
		it->release();
	}
	m->release();
	if (!nvr) return;
	OSString *s = OSString::withCString(value);
	if (s) { nvr->setProperty(key, s); s->release(); }
	nvr->release();
}

static void putNvram(const char *key, const char *value)
{
	if (gNoNvram || gQuiet) return;
	putNvramRaw(key, value);
}

// IODTNVRAM::sync(): commit the variables now. Without it a forced power-off after a
// GPU hang loses everything written since the last periodic commit.
extern "C" IOReturn rceNvramSyncImpl(void *nvram) __asm__("__ZN9IODTNVRAM4syncEv");

static void syncNvram(void)
{
	if (gNoNvram) return;
	OSDictionary *m = IOService::serviceMatching("IODTNVRAM");
	if (!m) return;
	OSIterator *it = IOService::getMatchingServices(m);
	m->release();
	if (!it) return;
	IOService *nvr = OSDynamicCast(IOService, it->getNextObject());
	if (nvr) { nvr->retain(); rceNvramSyncImpl(nvr); nvr->release(); }
	it->release();
}

static void sampleChildren(IOService *dev, const char *key)
{
	char out[512];
	size_t n = 0;
	n += (size_t)snprintf(out + n, sizeof(out) - n, "children=");
	OSIterator *ci = dev->getChildIterator(gIOServicePlane);
	unsigned count = 0;
	while (ci && count < 10) {
		OSObject *o = ci->getNextObject();
		if (!o) break;
		IOService *child = OSDynamicCast(IOService, o);
		if (!child) continue;
		n += (size_t)snprintf(out + n, sizeof(out) - n, "%s%s", count ? "," : "",
		                      child->getMetaClass()->getClassName());
		if (n >= sizeof(out) - 64) break;
		count++;
	}
	if (ci) ci->release();
	if (!count) snprintf(out, sizeof(out), "children=none");
	putNvram(key, out);
}

static void reporterThread(void *, wait_result_t)
{
	// Publish the status as soon as NVRAM exists and refresh it once the probe has
	// run: this is the line that survives a dead display.
	putNvram("renoirlab-boot", "kext-alive-fullblock-nodep");
	syncNvram();
	for (int i = 0; i < 40; i++) {
		putNvram(RCE_NVRAM_STATUS, gStatus);
		if (gStatusWritten) break;
		IOSleep(500);
	}

	IOSleep(15000);
	IOService *dev = findIgpu();
	if (!dev) { putNvram(RCE_NVRAM_ATTACH, "no-IGPU-found"); return; }
	sampleChildren(dev, RCE_NVRAM_ATTACH);

	IOSleep(30000);
	dev = findIgpu();
	if (!dev) return;
	sampleChildren(dev, RCE_NVRAM_ATTACH2);
}

static void startReporter(void)
{
	if (gReporterStarted) return;
	gReporterStarted = true;
	thread_t th = nullptr;
	if (kernel_thread_start(&reporterThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
}

// ---------------------------------------------------------------------------



// ---------------------------------------------------------------------------
struct RceKextSummaryHeader {
	uint32_t version;
	uint32_t entry_size;
	uint32_t numSummaries;
	uint32_t reserved;
};

static const uint32_t kSummaryEntrySize     = 0x88;
static const uint32_t kSummaryAddressOffset = 0x50;
static const uint32_t kSummarySizeOffset    = 0x58;

extern "C" RceKextSummaryHeader *gLoadedKextSummaries;

// v14 (sonda): igual que findKextBaseByName pero sin los filtros especificos de HWLibs; sirve para
// ubicar en runtime el kext AMDRadeonX6000 (el handler real, cuyo mapMemory override hay que enganchar).
static uint64_t findKextBaseLoose(const char *needle, char *dbg, size_t dbgLen)
{
	RceKextSummaryHeader *hdr = gLoadedKextSummaries;
	if (!hdr) { snprintf(dbg, dbgLen, "hdr=null"); return 0; }
	if ((uintptr_t)hdr < 0xFFFFFF8000000000ULL) {
		snprintf(dbg, dbgLen, "hdr=0x%llx", (unsigned long long)(uintptr_t)hdr);
		return 0;
	}
	uint32_t n = hdr->numSummaries;
	uint32_t es = hdr->entry_size;
	if (es != kSummaryEntrySize || n == 0 || n > 1024) {
		snprintf(dbg, dbgLen, "hdr ver=%u es=0x%x n=%u", hdr->version, es, n);
		return 0;
	}
	const char *base = (const char *)hdr + 0x10;
	for (uint32_t i = 0; i < n; i++) {
		const char *e = base + (size_t)i * es;
		char name[65];
		for (unsigned k = 0; k < 64; k++) name[k] = e[k];
		name[64] = 0;
		if (!hasSubstr(name, needle)) continue;
		// v15: evitar matches con AMDRadeonX6000Framebuffer / HWLibs / HWServices (v14 eligio mal).
		if (hasSubstr(name, "Framebuffer") || hasSubstr(name, "HWLibs") || hasSubstr(name, "HWServices"))
			continue;
		uint64_t addr = *(const uint64_t *)(e + kSummaryAddressOffset);
		uint64_t size = *(const uint64_t *)(e + kSummarySizeOffset);
		if (addr < 0xFFFFFF7E00000000ULL || addr >= 0xFFFFFF8100000000ULL) continue;
		if (size < 0x80000ULL) continue;                       // imagen real (X6000 ~2,3 MB)
		if (*(const volatile uint32_t *)addr != 0xFEEDFACF) continue;
		snprintf(dbg, dbgLen, "%.40s addr=0x%llx sz=0x%llx", name,
		         (unsigned long long)addr, (unsigned long long)size);
		return addr;
	}
	snprintf(dbg, dbgLen, "not-found");
	return 0;
}

// v17: como findKextBaseLoose pero sin el filtro de tamano (IOAcceleratorFamily2 es chico).
// El caller valida el contenido (prologo de la funcion buscada) antes de usar la direccion.
static uint64_t findKextBaseAny(const char *needle, char *dbg, size_t dbgLen, uint64_t *sizeOut)
{
	if (sizeOut) *sizeOut = 0;
	RceKextSummaryHeader *hdr = gLoadedKextSummaries;
	if (!hdr) { snprintf(dbg, dbgLen, "hdr=null"); return 0; }
	if ((uintptr_t)hdr < 0xFFFFFF8000000000ULL) {
		snprintf(dbg, dbgLen, "hdr=0x%llx", (unsigned long long)(uintptr_t)hdr);
		return 0;
	}
	uint32_t n = hdr->numSummaries;
	uint32_t es = hdr->entry_size;
	if (es != kSummaryEntrySize || n == 0 || n > 1024) {
		snprintf(dbg, dbgLen, "hdr ver=%u es=0x%x n=%u", hdr->version, es, n);
		return 0;
	}
	const char *base = (const char *)hdr + 0x10;
	for (uint32_t i = 0; i < n; i++) {
		const char *e = base + (size_t)i * es;
		char name[65];
		for (unsigned k = 0; k < 64; k++) name[k] = e[k];
		name[64] = 0;
		if (!hasSubstr(name, needle)) continue;
		uint64_t addr = *(const uint64_t *)(e + kSummaryAddressOffset);
		if (addr < 0xFFFFFF7E00000000ULL || addr >= 0xFFFFFF8100000000ULL) continue;
		if (sizeOut) *sizeOut = *(const uint64_t *)(e + kSummarySizeOffset);
		snprintf(dbg, dbgLen, "%.40s addr=0x%llx", name, (unsigned long long)addr);
		return addr;
	}
	snprintf(dbg, dbgLen, "not-found");
	return 0;
}

// Live-mode fix: make HWLibs recognise 0x1636.
//
// Measured in the working state: the firmware device-id table (const data at
// kext base + 0x57A970, 8-byte entries {u16 device_id, u16 pad, u32 type}) has no
// APU entry in the stock image, so the lookup falls back to type 9, which the
// firmware consumer rejects, and createCoreServices() aborts before GPUCAP.
// In the working state the live table has entry 0 rewritten to
//   {device 0x1636, type 3}
// and the lookup code is untouched (byte-identical to the carved stock binary).
// The scan covers entries 0..82 only, so the "free" slot 83 is never read; the
// working state overwrites entry 0, and so do we.
//
// The table lives in __TEXT.__const (read-only), so the write goes through the
// physical map: pmap_find_phys(kernel_pmap, va) -> page number, then
// ml_phys_write_double(paddr, value), which writes physmap_base + paddr (both
// primitives verified in the disassembly of this kernel build).
// ---------------------------------------------------------------------------

extern "C" void *kernel_pmap;
extern "C" unsigned int pmap_find_phys(void *pmap, uint64_t va);   // ppnum_t
extern "C" uint64_t ml_phys_read_double(uint64_t paddr);
extern "C" void ml_phys_write_double(uint64_t paddr, uint64_t data);
extern "C" void ml_phys_write(uint64_t paddr, uint32_t data);

// The system kernel collection (SystemKernelExtensions.kc) is mapped contiguously
// with a single per-boot base; each kext inside it keeps a fixed offset (vmaddr)
// from that base. Verified against the running system: AMDSupport
// (vmaddr 0x13B2C000), AMDRadeonX5000HWServices (0x457B000) and
// AMDRadeonX5000HWLibs (0x4582000) all resolve to the same collection base.
//
// Timing is what makes the patch possible: the OSKext summary for a kext appears
// when the kext is loaded, and HWServices (which loads HWLibs as a plugin) is
// loaded ~300 ms before HWLibs' constructor reads the firmware table. So we watch
// the summaries, and the moment any known collection kext shows up we derive the
// collection base and write the HWLibs table entry before HWLibs starts.
//
// Measured in the working state: entry 0 of the table is {device 0x1636, pad 0,
// type 3} and the lookup code is untouched; the table scan covers entries 0..82,
// so the "free" slot 83 is never read and entry 0 is the one to overwrite.

struct RceCollectionRef {
	const char *identifier;
	uint64_t    vmaddr;      // offset of that kext inside SystemKernelExtensions.kc
};

static const RceCollectionRef kCollectionRefs[] = {
	// vmaddrs: LC_FILESET_ENTRY de apple/SystemKernelExtensions-25G342.kc (build 25G342, solo analisis local), con `otool -l`.
	{ "com.apple.kext.AMDRadeonX5000HWServices", 0x457B000ULL },
	{ "com.apple.kext.AMDRadeonX5000HWLibs",     0x4582000ULL },
	{ "com.apple.kext.AMDSupport",               0x13B2C000ULL },
	{ "com.apple.iokit.IOAcceleratorFamily2",    0x14B65000ULL },
	{ "com.apple.driver.AGPM",                   0x13DA3000ULL },
	// v65 (carrera de arranque): la System KC se mapea entera y de una vez (~8,6-8,8 s de uptime),
	// pero las summaries de los kexts de AMD aparecen recien cuando cada uno se carga (~9,5-10 s) y
	// AMDRadeonX6000Framebuffer arranca a los ~9,8 s.  Medido en recovery/v64b-bucle-20261213 y
	// bueno-v63.log: IOGraphicsFamily es el primer kext de la MISMA coleccion que arranca y sale
	// 0,83-0,93 s antes del framebuffer, asi que su summary adelanta la base otro tanto.  IOAudioFamily
	// llega despues del framebuffer: sirve de refuerzo, no de atajo.
	// vmaddrs: LC_FILESET_ENTRY de apple/SystemKernelExtensions-25G342.kc (build 25G342, solo analisis local), con `otool -l`.
	{ "com.apple.iokit.IOGraphicsFamily",        0x14CE4000ULL },
	{ "com.apple.iokit.IOAudioFamily",           0x14BEA000ULL },
};
static const unsigned kCollectionRefCount = sizeof(kCollectionRefs) / sizeof(kCollectionRefs[0]);
// Fuente: apple/SystemKernelExtensions-25G342.kc (build 25G342, solo analisis local), comandos LC_FILESET_ENTRY vistos con `otool -l`.
static const uint64_t kHwLibsVmaddr = 0x4582000ULL;
static const uint64_t kHwLibsTableOff = 0x57A970ULL;
static const uint64_t kHwLibsEntry0 = 0x0000000300001636ULL;  // device 0x1636, type 3

static bool collectionBaseLooksValid(uint64_t base);

static bool scanSummariesForCollection(uint64_t *outBase, const char **outWhich,
                                       char *dbg, size_t dbgLen)
{
	RceKextSummaryHeader *hdr = gLoadedKextSummaries;
	if (!hdr || (uintptr_t)hdr < 0xFFFFFF8000000000ULL) {
		snprintf(dbg, dbgLen, "hdr=null");
		return false;
	}
	uint32_t n = hdr->numSummaries;
	uint32_t es = hdr->entry_size;
	if (es != kSummaryEntrySize || n == 0 || n > 1024) {
		snprintf(dbg, dbgLen, "hdr ver=%u es=0x%x n=%u", hdr->version, es, n);
		return false;
	}
	const char *table = (const char *)hdr + 0x10;
	for (uint32_t i = 0; i < n; i++) {
		const char *e = table + (size_t)i * es;
		char name[65];
		for (unsigned k = 0; k < 64; k++) name[k] = e[k];
		name[64] = 0;
		for (unsigned r = 0; r < kCollectionRefCount; r++) {
			if (!hasSubstr(name, kCollectionRefs[r].identifier)) continue;
			uint64_t addr = *(const uint64_t *)(e + kSummaryAddressOffset);
			if (addr < 0xFFFFFF7E00000000ULL || addr >= 0xFFFFFF8100000000ULL) continue;
			uint64_t base = addr - kCollectionRefs[r].vmaddr;
			// v65: no basta con restar el vmaddr; se exige que la base tenga dos cabeceras
			// Mach-O de kexts conocidos de la coleccion (ver collectionBaseLooksValid).
			if (!collectionBaseLooksValid(base)) continue;
			*outBase = base;
			*outWhich = kCollectionRefs[r].identifier;
			return true;
		}
	}
	snprintf(dbg, dbgLen, "n=%u not-found", n);
	return false;
}

// --- Framebuffer VBIOS source: readAtomBios replacement -----------------------
//
// On an APU there is no PCI ROM window, so AmdBiosParserHelper::readAtomBios()
// (which tries EFI then PCI ATOM images) returns an error, createBiosParser()
// returns null, and createControllerCoreServices() fails before GPUCAP. The
// VBIOS does exist in the ACPI VFCT table. This stub replaces readAtomBios with
// our own: pull VFCT from the ACPI platform expert, find the 0x55AA ROM image
// inside it, validate the image checksum, copy it into the parser image buffer
// (parser+0x48, max 0x10000) and store the size (parser+0x10048).
//
// readAtomBios is a virtual method of AMDRadeonX6000_AmdBiosParserHelper; its
// runtime address is framebuffer base + 0x173A2 (offsets from Apple's own binary).
// The patch is a 12-byte absolute jump to this stub, written through the physical
// map because the kext text is read-only.

// getACPITableData() is protected in IOACPIPlatformExpert; access it through a
// derived accessor. We never instantiate this class, we only reinterpret the live
// platform expert (an AppleACPIPlatformExpert, a subclass) and the virtual call
// dispatches to its override.
class RceACPIAccess : public IOACPIPlatformExpert
{
public:
	const OSData *acpiTable(const char *name, UInt32 instance)
	{ return this->getACPITableData(name, instance); }
};

// Fuente: apple/SystemKernelExtensions-25G342.kc (build 25G342, solo analisis local), comandos LC_FILESET_ENTRY vistos con `otool -l`.
static const uint64_t kFbCollectionVmaddr   = 0x0BF54000ULL;
static const uint64_t kFbReadAtomBiosOffset = 0x173A2ULL;

// v65: una base de la coleccion es valida si esta alineada, cae en el rango de kexts y tiene la firma
// Mach-O de DOS kexts distintos en sus vmaddrs conocidos (HWLibs 0x4582000 y el framebuffer
// X6000 0xBF54000).  Con esto una summary de otra coleccion (p.ej. la BootKC, que tiene su propia
// base) o un vmaddr equivocado no se acepta y el hilo sigue esperando; leer esos dos offsets es
// seguro porque la System KC se mapea completa antes de que aparezca cualquier summary suya.
static bool collectionBaseLooksValid(uint64_t base)
{
	if (base < 0xFFFFFF7E00000000ULL || base >= 0xFFFFFF8100000000ULL) return false;
	if (base & 0xFFFULL) return false;
	// v65: se acotan LAS DOS direcciones derivadas, no solo la base: una summary con el mismo nombre
	// de otra coleccion daria una base que pasa rango/alineacion y estas lecturas caerian fuera de
	// todo mapeo (fallo de pagina en modo kernel = panic de arranque).
	uint64_t a1 = base + kHwLibsVmaddr, a2 = base + kFbCollectionVmaddr;
	if (a1 < 0xFFFFFF7E00000000ULL || a1 >= 0xFFFFFF8100000000ULL) return false;
	if (a2 < 0xFFFFFF7E00000000ULL || a2 >= 0xFFFFFF8100000000ULL) return false;
	if (*(const volatile uint32_t *)(uintptr_t)a1 != 0xFEEDFACF) return false;
	if (*(const volatile uint32_t *)(uintptr_t)a2 != 0xFEEDFACF) return false;
	return true;
}

static IOService *gIgpuNode;
static volatile int gVbiosRomProp;
static volatile uint64_t gVbiosCalls;
static volatile uint64_t gVbiosTableLen;
static volatile uint64_t gVbiosImageLen;
static volatile unsigned gVbiosVendor;
static volatile unsigned gVbiosDevice;
static volatile int      gVbiosResult = -1;

static bool vbiosImageValidate(const uint8_t *img, unsigned long size)
{
	if (!img || size < 3) return false;
	if (img[0] != 0x55 || img[1] != 0xAA) return false;
	unsigned long imgSize = (unsigned long)img[2] << 9;
	if (imgSize == 0 || imgSize > size) return false;
	uint8_t sum = 0;
	for (unsigned long i = 0; i < imgSize; i++) sum = (uint8_t)(sum + img[i]);
	return sum == 0;
}

// The ATOM firmware services derive the master data table pointer from the ROM
// header. On this APU VBIOS the field Apple reads yields 0, so every ATOM table
// (PSP directory, VRAM info, object info) comes out null and controller services
// fail. Detect which ROM-header field actually points at a valid master data table
// and rewrite Apple's field so its own parser finds the real tables.
static char gVbiosDump[640];

// AmdTtlServices::cosGetVbiosRomImage reads the "ATY,bin_image" property from the
// GPU's IOPCIDevice to hand the VBIOS to the TTL firmware bring-up (BGM). Apple only
// fills it from EFI device-properties on real Macs, so on an APU the property is
// absent and BGM init fails. Publish the VBIOS we already read from ACPI VFCT.
static void publishVbiosProperty(const uint8_t *img, unsigned long imgSize)
{
	gVbiosRomProp = 4;                       // no node captured
	if (!gIgpuNode) return;
	OSData *rom = OSData::withBytes(img, (UInt32)imgSize);
	if (!rom) { gVbiosRomProp = 3; return; }
	gVbiosRomProp = gIgpuNode->setProperty("ATY,bin_image", rom) ? 1 : 2;
	rom->release();
}

static void analyzeVbiosImage(uint8_t *dst, unsigned long imgSize)
{
	int n = 0;
	n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, "img=0x%lx", imgSize);
	if (imgSize < 0x100) return;
	unsigned long romOff = *(uint16_t *)(dst + 0x48);
	n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, " rom=0x%lx", romOff);
	if (romOff + 0x4A > imgSize) return;
	unsigned f20 = *(uint16_t *)(dst + romOff + 0x20);
	n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, " rev=%d.%d f20=0x%x",
	              dst[romOff + 2] & 0x3F, dst[romOff + 3] & 0x3F, f20);

	auto looksLikeMasterTable = [&](unsigned off) -> bool {
		if (off < 0x30 || (unsigned long)off + 0x4A > imgSize) return false;
		if ((dst[off + 2] & 0x3F) != 2) return false;
		int nz = 0;
		for (unsigned i = 0; i < 0x30; i += 2) {
			unsigned v = *(uint16_t *)(dst + off + 4 + i);
			if (v != 0 && (unsigned long)v < imgSize) nz++;
		}
		return nz >= 3;
	};
	bool a = looksLikeMasterTable(f20);
	n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, " A=%d romprop=%d", a, (int)gVbiosRomProp);

	// The Renoir VBIOS stores its VRAM info at master-list entry 0x1E, while Apple's parser
	// reads entry 0x1C (0). Only read and logged here: no remap (ficha 0045).
	unsigned mdtOff = a ? f20 : 0;
	if (mdtOff && (unsigned long)mdtOff + 0x4A <= imgSize) {
		uint16_t *list = (uint16_t *)(dst + mdtOff + 4);
		unsigned e28 = list[28], e30 = list[30];
		n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, " e28=0x%x e30=0x%x", e28, e30);
		// Master-data-table entries the ATOM services consume (offsets/2): asicInit
		// 0x0C, smuInfo 0x14, pspDirectory 0x16, vramUsage 0x1A, fwInfo 0x1C,
		// objectInfo 0x30, dcInfo 0x3A, vramInfo 0x3C. They decide which ATOM
		// objects exist, i.e. whether the object-info/PSP patches apply.
		if (n < (int)sizeof(gVbiosDump) - 96) {
			static const unsigned idx[8] = {6, 10, 11, 13, 14, 24, 29, 30};
			n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, " mdt=");
			for (unsigned k = 0; k < 8; k++)
				n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, "%u:%x,", idx[k] * 2, list[idx[k]]);
		}
		// Ficha 0045: sin remapeo 30->28. integratedsysteminfo es frev 1 (ficha 0044) y createVramInfo de Apple solo acepta frev 2 (x6kfb.s:101057-101058): el remapeo no tenia efecto.
		// Ficha 0044 (solo lectura): cabecera comun de integratedsysteminfo (atomfirmware.h:232-237)
		// y sus primeros 0x40 bytes, para decodificarla fuera segun frev/crev.
		if (e30 != 0 && (unsigned long)e30 + 0x40 <= imgSize) {
			const uint8_t *t = dst + e30;
			n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, " isi=%u/%u/%u",
			              (unsigned)(t[0] | (t[1] << 8)), (unsigned)t[2], (unsigned)t[3]);
			n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, " isiraw=");
			for (unsigned i = 0; i < 0x40; i++)
				n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, "%02x", t[i]);
		} else if (e30 != 0) {
			n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, " isi=oob");
		}
	}
	// first bytes of each candidate master table for the record
	unsigned show = f20;
	if ((unsigned long)show + 0x20 < imgSize) {
		n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, " mdt=");
		for (unsigned i = 0; i < 0x4A && n < (int)sizeof(gVbiosDump) - 4; i++)
			n += snprintf(gVbiosDump + n, sizeof(gVbiosDump) - n, "%02x", dst[show + i]);
	}
}

extern "C" int rceReadAtomBios(void *self)
{
	static const int kErr = (int)0xE00002C9;   // kIOReturnInternalError
	gVbiosCalls++;
	if (!self) { gVbiosResult = -2; return kErr; }

	IOPlatformExpert *pe = IOService::getPlatform();
	if (!pe) return kErr;
	RceACPIAccess *acpi = reinterpret_cast<RceACPIAccess *>(pe);
	const OSData *vfct = acpi->acpiTable("VFCT", 0);
	if (!vfct) return kErr;

	const uint8_t *table = (const uint8_t *)vfct->getBytesNoCopy();
	unsigned long tableLen = (unsigned long)vfct->getLength();
	gVbiosTableLen = tableLen;
	if (!table || tableLen < 0x200) { gVbiosResult = -3; return kErr; }

	uint8_t *dst = (uint8_t *)self + 0x48;
	int fallback = -1;
	unsigned long fallbackSize = 0;
	for (unsigned long off = 0; off + 0x240 < tableLen; off++) {
		if (table[off] != 0x55 || table[off + 1] != 0xAA) continue;
		unsigned long imgSize = (unsigned long)table[off + 2] << 9;
		if (imgSize < 0x1000 || imgSize > 0x10000) continue;
		if (off + imgSize > tableLen) continue;
		for (unsigned long i = 0; i < imgSize; i++) dst[i] = table[off + i];
		if (!vbiosImageValidate(dst, imgSize)) continue;

		// PCI expansion ROM header: PCIR pointer at 0x18, ids inside the PCIR struct.
		unsigned pcir = (unsigned)dst[0x18] | ((unsigned)dst[0x19] << 8);
		unsigned vendor = 0, device = 0;
		if (pcir && pcir + 8 <= imgSize && dst[pcir] == 'P' && dst[pcir + 1] == 'C' &&
		    dst[pcir + 2] == 'I' && dst[pcir + 3] == 'R') {
			vendor = (unsigned)dst[pcir + 4] | ((unsigned)dst[pcir + 5] << 8);
			device = (unsigned)dst[pcir + 6] | ((unsigned)dst[pcir + 7] << 8);
		}
		gVbiosVendor = vendor;
		gVbiosDevice = device;
		gVbiosImageLen = imgSize;
		if (vendor == 0x1002 && device == 0x1636) {
			*(uint64_t *)((uint8_t *)self + 0x10048) = imgSize;
			gVbiosResult = 0;
			publishVbiosProperty(dst, imgSize);
			analyzeVbiosImage(dst, imgSize);
			return 0;
		}
		if (fallback < 0) {
			fallback = 0;
			fallbackSize = imgSize;
		}
	}
	if (fallback == 0) {
		// No exact APU match: still hand over the checksum-valid image.
		*(uint64_t *)((uint8_t *)self + 0x10048) = fallbackSize;
		publishVbiosProperty(dst, fallbackSize);
		analyzeVbiosImage(dst, fallbackSize);
		gVbiosResult = 1;
		return 0;
	}
	gVbiosResult = -4;
	return kErr;
}

// AmdAsicInfo::populateMemoryConfig() asks the ATOM services for memory type and
// width. On an APU the VRAM-info table is not found by Apple's ATOM parser (same
// reason the good state shows createVramInfo asserts), so it returns 0 and core
// services creation aborts. Supply the values the working state ends up with.
extern "C" int rcePopulateMemoryConfig(void *self)
{
	if (self) {
		// VideoMemoryType enum (AmdStringUtilities::stringifyMemoryType):
		// 1 DDR2, 2 GDDR5, 3 DDR3, 4 DDR4, 5 HBM, 6 GDDR6. 0x30 was outside the
		// enum (decl; cmp 5; ja Unknown) and printed "Type: Unknown"; the good
		// boot prints DDR4.
		*(uint32_t *)((uint8_t *)self + 0x130) = 4;      // memory type: DDR4
		*(uint32_t *)((uint8_t *)self + 0x134) = 128;    // memory width (bits)
	}
	return 0;                                            // kIOReturnSuccess
}

// Write a 12-byte absolute jump (movabs rax, stub; jmp rax) at target, through the
// physical map, after verifying the expected stock prologue.
static bool rcePatchJump(uint64_t target, const uint8_t *stock, unsigned stockLen,
                         void *stub, char *dbg, size_t dbgLen)
{
	const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)target;
	for (unsigned i = 0; i < stockLen; i++) {
		if (t[i] != stock[i]) {
			snprintf(dbg, dbgLen, "0x%llx bytes=0x%02x%02x%02x%02x",
			         (unsigned long long)target, t[0], t[1], t[2], t[3]);
			return false;
		}
	}
	uint8_t code[12];
	code[0] = 0x48; code[1] = 0xB8;
	uint64_t a = (uint64_t)(uintptr_t)stub;
	for (unsigned i = 0; i < 8; i++) code[2 + i] = (uint8_t)(a >> (8 * i));
	code[10] = 0xFF; code[11] = 0xE0;

	unsigned ppn = pmap_find_phys(kernel_pmap, target);
	if (!ppn) { snprintf(dbg, dbgLen, "0x%llx nopfn", (unsigned long long)target); return false; }
	uint64_t paddr = ((uint64_t)ppn << 12) | (target & 0xFFFULL);
	uint64_t lo, hi;
	memcpy(&lo, code, 8);
	memcpy(&hi, code + 8, 4);
	ml_phys_write_double(paddr, lo);
	ml_phys_write(paddr + 8, (uint32_t)hi);
	bool ok = true;
	for (unsigned i = 0; i < 12; i++) if (t[i] != code[i]) ok = false;
	snprintf(dbg, dbgLen, "0x%llx %s", (unsigned long long)target, ok ? "ok" : "verify-failed");
	return ok;
}

// Patch an arbitrary byte range through the physical map (read-modify-write 8-byte
// words within the page), after verifying the expected stock bytes.
static bool rcePatchBytes(uint64_t target, const uint8_t *stock, const uint8_t *repl,
                          unsigned len, char *dbg, size_t dbgLen)
{
	const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)target;
	for (unsigned i = 0; i < len; i++) {
		if (t[i] != stock[i]) {
			snprintf(dbg, dbgLen, "0x%llx b=0x%02x%02x", (unsigned long long)target, t[0], t[1]);
			return false;
		}
	}
	unsigned ppn = pmap_find_phys(kernel_pmap, target);
	if (!ppn) { snprintf(dbg, dbgLen, "0x%llx nopfn", (unsigned long long)target); return false; }
	uint64_t paddr = ((uint64_t)ppn << 12) | (target & 0xFFFULL);
	for (unsigned i = 0; i < len; ) {
		uint64_t va = target + i;
		uint64_t wordVa = va & ~7ULL;
		unsigned off = (unsigned)(va - wordVa);
		unsigned n = 8 - off;
		if (n > len - i) n = len - i;
		uint64_t word = ml_phys_read_double(paddr - (target - wordVa));
		for (unsigned j = 0; j < n; j++) {
			unsigned shift = 8 * (off + j);
			word = (word & ~(0xFFULL << shift)) | ((uint64_t)repl[i + j] << shift);
		}
		ml_phys_write_double(paddr - (target - wordVa), word);
		i += n;
	}
	bool ok = true;
	for (unsigned i = 0; i < len; i++) if (t[i] != repl[i]) ok = false;
	snprintf(dbg, dbgLen, "0x%llx %s", (unsigned long long)target, ok ? "ok" : "verify-failed");
	return ok;
}

// AmdAtomFwServices::initializeAtomDataTable aborts on the first ATOM table the APU
// VBIOS does not provide (the PSP directory entry is 0), so the VRAM-info and
// object-info (connector) tables are never created and createLinks() fails. Make the
// per-table failure branches fall through and force the success return: each creation
// is still attempted with its real offset, and tables that are genuinely absent simply
// stay null (later callers log an assert and get an error, as in the working state).
static bool patchAtomDataTable(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	struct AtomPatch { uint64_t off; uint8_t stock[6]; uint8_t repl[6]; unsigned len; };
	static const AtomPatch patches[] = {
		{0x55271, {0x0F,0x84,0xE6,0x00,0x00,0x00}, {0x90,0x90,0x90,0x90,0x90,0x90}, 6},
		{0x5528F, {0x0F,0x84,0xD1,0x00,0x00,0x00}, {0x90,0x90,0x90,0x90,0x90,0x90}, 6},
		{0x552B0, {0x0F,0x84,0xB9,0x00,0x00,0x00}, {0x90,0x90,0x90,0x90,0x90,0x90}, 6},
		{0x552D1, {0x0F,0x84,0xA1,0x00,0x00,0x00}, {0x90,0x90,0x90,0x90,0x90,0x90}, 6},
		{0x552F2, {0x0F,0x84,0x89,0x00,0x00,0x00}, {0x90,0x90,0x90,0x90,0x90,0x90}, 6},
		{0x55313, {0x74,0x75}, {0x90,0x90}, 2},
		{0x55330, {0x74,0x61}, {0x90,0x90}, 2},
		{0x55352, {0x75,0x59}, {0xEB,0x59}, 2},
	};
	int ok = 0, fail = 0;
	char tmp[96];
	for (unsigned i = 0; i < sizeof(patches) / sizeof(patches[0]); i++) {
		if (rcePatchBytes(collectionBase + kFbCollectionVmaddr + patches[i].off,
		                  patches[i].stock, patches[i].repl, patches[i].len, tmp, sizeof(tmp)))
			ok++;
		else {
			fail++;
			if (fail == 1) snprintf(dbg, dbgLen, "fail@0x%llx %s",
			                        (unsigned long long)patches[i].off, tmp);
		}
	}
	if (!fail) snprintf(dbg, dbgLen, "atom=%d/%d ok", ok, (int)(sizeof(patches) / sizeof(patches[0])));
	return fail == 0;
}

static bool patchFramebufferReadAtomBios(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t stock[16] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56,
		0x41, 0x54, 0x53, 0x48, 0x83, 0xEC, 0x10, 0x49
	};
	uint64_t target = collectionBase + kFbCollectionVmaddr + kFbReadAtomBiosOffset;
	return rcePatchJump(target, stock, sizeof(stock), (void *)(uintptr_t)&rceReadAtomBios, dbg, dbgLen);
}

// The framebuffer's enableController calls the controller powerUp, which asks the
// PowerPlay helper to send a PPLIB IRI to the accelerator. The accelerator needs the
// GPU firmware (TTL/SMU) to answer; until that path is implemented it panics the
// machine. Return success from the helper so the framebuffer can come up and the
// system boots instead of panicking.
extern "C" int rcePowerPlayPowerUp(void *)
{
	return 0;   // kIOReturnSuccess
}

static bool patchPowerPlayPowerUp(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t stock[16] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56,
		0x41, 0x54, 0x53, 0x48, 0x83, 0xEC, 0x10, 0x48
	};
	uint64_t target = collectionBase + kFbCollectionVmaddr + 0x104A0ULL;
	return rcePatchJump(target, stock, sizeof(stock), (void *)(uintptr_t)&rcePowerPlayPowerUp, dbg, dbgLen);
}

static bool patchFramebufferMemoryConfig(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t stock[16] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x56, 0x53, 0x48,
		0x89, 0xFB, 0x48, 0x8B, 0x7F, 0x38, 0x48, 0x8B
	};
	uint64_t target = collectionBase + kFbCollectionVmaddr + 0x3BF12ULL;
	return rcePatchJump(target, stock, sizeof(stock), (void *)(uintptr_t)&rcePopulateMemoryConfig, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// SMU 12 (Renoir) in HWLibs.
//
// smu_init_function_pointer_list (HWLibs collection vmaddr 0x45f00a3) maps the SMU IP
// version to an enum (0x45efc1c: 9.0.0->0 ... 11.0.13->0xA, 11.5->0xB, 12.0.0->0xC,
// 12.0.1->0xD) and only has backends for enums 0..0xA. Renoir's SMU 12 falls into the
// "Unsupported hw version!" block, returns 2, smu_sw_init fails and the whole TTL
// (accelerator) init aborts with "SMU init/power-up failed".
//
// Apple ships a "dummy SMU" overlay (0x45f0f9f, smu_dummy.c) that installs no-op
// handlers into the function table at smu+0x6c0..0x7a8 for SMU-less operation. For
// SMU 12 we install that overlay and return success: the GPU stays at the clocks the
// platform firmware left it at (the equivalent of running Linux amdgpu with dpm=0).
// Every slot the overlay leaves NULL is null-checked by its caller (scanned), except
// +0x6e8 (full ASIC reset, 0x45ed744), which gets our own stub returning failure.
//
// Patch: the unsupported block at 0x45f0159 becomes
//     mov rdi, rbx ; mov esi, r15d ; movabs rax, rceSmuUnsupported ; call rax
//     mov r14d, eax ; jmp 0x45f0126
// so any other unsupported version still returns 2, as stock.
// ---------------------------------------------------------------------------
static const uint64_t kSmuUnsupportedSite = 0x45f0159ULL;
static const uint64_t kSmuDummyOverlay    = 0x45f0f9fULL;
static const uint64_t kSmuFnTableReset    = 0x6e8ULL;
static uint64_t        gSmuDummyOverlayVa;
static volatile int    gSmuHookCalls;
static volatile int    gSmuHookVersion = -1;
static volatile int    gSmuHookResult  = -1;
static volatile int    gSmuResetCalls;

extern "C" int rceSmuFullAsicReset(void *, void *)
{
	gSmuResetCalls++;
	return 1;   // not supported without a real SMU 12 backend: report failure
}

extern "C" int rceSmuUnsupported(void *smu, uint32_t version)
{
	gSmuHookCalls++;
	gSmuHookVersion = (int)version;
	if ((version != 0xC && version != 0xD) || !gSmuDummyOverlayVa) {
		gSmuHookResult = 2;
		return 2;   // stock result for an unsupported SMU
	}
	typedef int (*OverlayFn)(void *);
	((OverlayFn)(uintptr_t)gSmuDummyOverlayVa)(smu);
	*(uint64_t *)((uint8_t *)smu + kSmuFnTableReset) = (uint64_t)(uintptr_t)&rceSmuFullAsicReset;
	gSmuHookResult = 0;
	return 0;
}

static bool patchSmuUnsupported(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t overlayStock[16] = {
		0x55, 0x48, 0x89, 0xE5, 0x48, 0x8D, 0x05, 0x88,
		0xFE, 0xFF, 0xFF, 0x48, 0x89, 0x87, 0xC8, 0x06
	};
	uint64_t overlay = collectionBase + kSmuDummyOverlay;
	const volatile uint8_t *o = (const volatile uint8_t *)(uintptr_t)overlay;
	for (unsigned i = 0; i < sizeof(overlayStock); i++) {
		if (o[i] != overlayStock[i]) {
			snprintf(dbg, dbgLen, "overlay-mismatch@%u", i);
			return false;
		}
	}
	gSmuDummyOverlayVa = overlay;

	static const uint8_t stock[23] = {
		0x48, 0x8D, 0x15, 0x6B, 0x7C, 0x24, 0x00,   // lea rdx, "smu_init_function_pointer_list"
		0x48, 0x8D, 0x0D, 0x83, 0x7C, 0x24, 0x00,   // lea rcx, "../../../src/smu_internal.c"
		0x4C, 0x8D, 0x0D, 0x98, 0x7C, 0x24, 0x00,   // lea r9,  "Unsupported hw version!"
		0x48, 0x89                                  // mov rdi, rbx (first 2 bytes)
	};
	uint8_t repl[23];
	unsigned n = 0;
	repl[n++] = 0x48; repl[n++] = 0x89; repl[n++] = 0xDF;          // mov rdi, rbx
	repl[n++] = 0x44; repl[n++] = 0x89; repl[n++] = 0xFE;          // mov esi, r15d
	repl[n++] = 0x48; repl[n++] = 0xB8;                            // movabs rax, imm64
	uint64_t fn = (uint64_t)(uintptr_t)&rceSmuUnsupported;
	for (unsigned i = 0; i < 8; i++) repl[n++] = (uint8_t)(fn >> (8 * i));
	repl[n++] = 0xFF; repl[n++] = 0xD0;                            // call rax
	repl[n++] = 0x41; repl[n++] = 0x89; repl[n++] = 0xC6;          // mov r14d, eax
	// jmp rel8 to 0x45f0126; this instruction ends at site + 23 = 0x45f0170
	repl[n++] = 0xEB; repl[n++] = (uint8_t)(int8_t)(0x45f0126LL - 0x45f0170LL);
	if (n != sizeof(repl)) {
		snprintf(dbg, dbgLen, "len=%u", n);
		return false;
	}
	return rcePatchBytes(collectionBase + kSmuUnsupportedSite, stock, repl, sizeof(repl), dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// PSP 12 (Renoir) in HWLibs.
//
// 0x45cbd44 maps the PSP (MP0) IP version to an enum at psp+0x7d94: 9.0.x->1/2,
// 10.0.x->3/4, 11.0.x->5..0xF, 11.5->0x10, 12.0.1->0x11, 13.0.x->0x12..0x14, and
// anything else (Renoir's 12.0.0) -> 0 + failure, so psp_sw_init fails and TTL aborts
// with "PSP init/power-up failed". The function-table builder (0x45cbf88) only has
// backends for {1,2} and {5,6,8..15}; 0x11 has none either.
//
// PSP v12 keeps the v11 ring/command interface (the Linux driver's psp_v12_0 is a
// trimmed copy of psp_v11_0), and on the APU the sOS is already running when the
// driver starts (tOS 0.11.0.88 reported before init), so the v11 bootloader steps
// find it alive and skip. Map 12.0.x to the 11.0.0 backend (enum 5):
//   0x45cbe06: cmp [r14+0x10],1 ; jne fail ; mov [rbx+0x7d94],0x11
//           -> nop5 ; nop2      ;            mov [rbx+0x7d94],5
// ---------------------------------------------------------------------------
static bool patchPspVersion(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t stock[17] = {
		0x41, 0x83, 0x7E, 0x10, 0x01,                               // cmp dword [r14+0x10], 1
		0x75, 0x46,                                                 // jne 0x45cbe53
		0xC7, 0x83, 0x94, 0x7D, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00  // mov dword [rbx+0x7d94], 0x11
	};
	static const uint8_t repl[17] = {
		0x0F, 0x1F, 0x44, 0x00, 0x00,                               // nop dword [rax+rax]
		0x66, 0x90,                                                 // nop
		0xC7, 0x83, 0x94, 0x7D, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00  // mov dword [rbx+0x7d94], 5
	};
	if (!rcePatchBytes(collectionBase + 0x45cbe06ULL, stock, repl, sizeof(stock), dbg, dbgLen))
		return false;

	// Measured on the live boot (instrumented psp_sw_init): the IP info handed to the
	// PSP on this ASIC is 11.0.3, which maps to enum 7 -- the one hole in the
	// function-table builder's set {5,6,8..15} (stage 9, return 1). Map 11.0.3 to the
	// 11.0.0 backend as well; every later switch on psp+0x7d94 knows enum 5.
	static const uint8_t stock7[10] = { 0xC7, 0x83, 0x94, 0x7D, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00 };
	static const uint8_t repl7[10]  = { 0xC7, 0x83, 0x94, 0x7D, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00 };
	return rcePatchBytes(collectionBase + 0x45cbebbULL, stock7, repl7, sizeof(stock7), dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// psp_sw_init (HWLibs 0x45cbbf0), reimplemented with the same steps and results so
// the failing stage and the PSP IP version it receives are recorded (its asserts
// only reach the log as an opaque TTL event). Layout read from Apple's binary:
//   h:   +0x0 u32 size(0x278) | +0x4 ip info (0x260 bytes; +0x8 major, +0xc minor,
//        +0x10 rev relative to h+4) | +0x268 u64 | +0x270 ctx
//   out: +0x0 u32 size(0x10) | +0x4 u32 flags | +0x8 psp object
// Callees (collection vmaddrs): alloc 0x45ceb90(ctx,size,1,&p), init 0x45cece5(ctx,p,size),
// version map 0x45cbd44(p,h+4), function table 0x45cbf88(p), free 0x45cec0b(ctx,p,size),
// post 0x45cbbae(p), event 0x45cf7c0(p,id,hw,type,msg).
// ---------------------------------------------------------------------------
static uint64_t        gHwBase;   // collection base (runtime)
static volatile int    gPspCalls;
static volatile int    gPspStage = -1;
static volatile int    gPspRet;
static volatile uint32_t gPspMajor, gPspMinor, gPspRev, gPspEnum;

#define HWFN(type, off) ((type)(uintptr_t)(gHwBase + (off)))

extern "C" int rcePspSwInit(uint8_t *h, uint8_t *out)
{
	typedef int  (*AllocFn)(void *, uint32_t, uint32_t, uint8_t **);
	typedef int  (*InitFn)(void *, void *, uint32_t);
	typedef int  (*OneFn)(void *);
	typedef int  (*MapFn)(void *, void *);
	typedef void (*FreeFn)(void *, void *, uint32_t);
	typedef void (*EventFn)(void *, uint32_t, uint32_t, uint32_t, const char *);

	gPspCalls++;
	gPspStage = 0;
	if (!h || !out) return 1;
	gPspMajor = *(uint32_t *)(h + 0xc);
	gPspMinor = *(uint32_t *)(h + 0x10);
	gPspRev   = *(uint32_t *)(h + 0x14);
	void *ctx = *(void **)(h + 0x270);
	if (!ctx)                          { gPspStage = 1; return 1; }
	if (!*(uint64_t *)(h + 0x268))     { gPspStage = 2; return 1; }
	if (*(uint32_t *)(h + 8) != 1)     { gPspStage = 3; return 1; }
	if (*(uint32_t *)h != 0x278)       { gPspStage = 4; return 1; }
	if (*(uint32_t *)out != 0x10)      { gPspStage = 5; return 1; }
	*(uint64_t *)(out + 8) = 0;

	uint8_t *p = nullptr;
	int r = HWFN(AllocFn, 0x45ceb90ULL)(ctx, 0x7e50, 1, &p);
	if (r) { gPspStage = 6; gPspRet = r; return r; }
	r = HWFN(InitFn, 0x45cece5ULL)(ctx, p, 0x7e50);
	if (r) { gPspStage = 7; gPspRet = r; return r; }

	r = HWFN(MapFn, 0x45cbd44ULL)(p, h + 4);
	gPspEnum = *(uint32_t *)(p + 0x7d94);
	if (!r) {
		r = HWFN(OneFn, 0x45cbf88ULL)(p);
		if (r) gPspStage = 9;
	} else {
		gPspStage = 8;
	}
	if (r) {
		gPspRet = r;
		HWFN(FreeFn, 0x45cec0bULL)(ctx, p, 0x7e50);
		return 2;
	}

	*(uint32_t *)out = 0x10;
	*(uint64_t *)(out + 8) = (uint64_t)(uintptr_t)p;
	*(uint32_t *)(out + 4) = 0x200000;
	*(void **)(p + 0x10) = ctx;
	*(uint64_t *)(p + 8) = *(uint64_t *)(h + 0x268);
	memcpy(p + 0x30, h + 4, 0x260);
	HWFN(OneFn, 0x45cbbaeULL)(p);
	HWFN(EventFn, 0x45cf7c0ULL)(p, 0xc0201, *(uint32_t *)(h + 0xc), 2, "psp_sw_init finished \n");
	gPspStage = 10;
	gPspRet = 0;
	return 0;
}

static bool patchPspSwInit(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t stock[16] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56,
		0x41, 0x54, 0x53, 0x48, 0x83, 0xEC, 0x10, 0x48
	};
	return rcePatchJump(collectionBase + 0x45cbbf0ULL, stock, sizeof(stock),
	                    (void *)(uintptr_t)&rcePspSwInit, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// GC (graphics core) version.
//
// 0x4588f7c packs the GC IP version (u32 major, minor, rev at rdi) into
// major<<16|minor<<8|rev; 17 GC call sites use it for every version decision,
// including gc_init_fcn_ptr_list (0x458a2d9), whose backends are 8.0.10, 9.0.1
// (Vega10), 9.2.1 (Vega12), 9.4.0, 10.1.{0,1,2,10}, 10.3.0-5. Renoir's GFX 9.3 falls into
// "Invalid hc version" and gc_sw_init fails ("GC init/power-up failed").
//
// Replace the packer with ours: same result, but the raw version is recorded, and an
// unsupported GFX9 is presented as 9.0.1 -- the Linux driver runs Raven (9.1) and
// Renoir (9.3) on the same gfx_v9_0 code as Vega10, with per-ASIC golden settings.
// Every GC call site goes through the packer, so they all see one consistent version.
// ---------------------------------------------------------------------------
static volatile int      gGcCalls;
static volatile uint32_t gGcRaw, gGcMapped;

extern "C" uint32_t rceGcPackVersion(const uint32_t *v)
{
	uint32_t raw = (v[0] << 16) | (v[1] << 8) | v[2];
	uint32_t out = raw;
	if (v[0] == 9 && raw != 0x90001 && raw != 0x90201 && raw != 0x90400)
		out = 0x90001;
	gGcCalls++;
	gGcRaw = raw;
	gGcMapped = out;
	return out;
}

// ---------------------------------------------------------------------------
// Multimedia queues (2026-12-08, boot 16:06). startMMEngineQueues (HWLibs 0x4631830,
// called from 0x4631137) asks TTL for the VIDEO_DECODE queue count; on Renoir the query
// fails (status 4) and the whole accelerator start fails. Apple's own path for count 0
// creates no video engines and returns success, so on a failed query take that path:
//   0x4631873: test eax,eax ; je 0x46318ab  ->  test eax,eax ; jmp 0x4631899 (r15d=0)
// NOTE 16:20: the message came from the teardown twin (0x4631c00), not the cause. Opt-in -rceMmSkip.
static bool gNoMmSkip;
static bool gMmSkip; // -rceMmSkip: opt-in (16:15 boot showed the video message is teardown noise)
static bool patchMmQueuesSkip(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoMmSkip) { snprintf(dbg, dbgLen, "off"); return true; }
	static const uint8_t stock[6] = { 0x85, 0xC0, 0x74, 0x34, 0x41, 0x89 };
	static const uint8_t repl[6]  = { 0x85, 0xC0, 0xEB, 0x22, 0x41, 0x89 };
	return rcePatchBytes(collectionBase + 0x4631873ULL, stock, repl, sizeof(stock), dbg, dbgLen);
}

static bool patchGcVersion(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t stock[16] = {
		0x55, 0x48, 0x89, 0xE5, 0x8B, 0x0F, 0x8B, 0x47,
		0x04, 0xC1, 0xE1, 0x10, 0xC1, 0xE0, 0x08, 0x09
	};
	return rcePatchJump(collectionBase + 0x4588f7cULL, stock, sizeof(stock),
	                    (void *)(uintptr_t)&rceGcPackVersion, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// IP firmware: AmdTtlServices::getFirmware (HWLibs 0x462e200; "getIpFw").
//
//   bool getIpFw(self, const char *name, TtlFwInfo *info)
//   info: +0x0 void *buf | +0x8 u32 bufSize | +0xc u32 outSize
//   self: +0x8 device (property source) | +0x968 u32 firmware type | +0x970 directory
//   directory: per type t, at dir + t*24 + 4: u32 count, +0xc entry **entries
//   entry:     +0x0 const char *name | +0x8 u32 size | +0x10 const void *data |
//              +0x18 const char *sideloadEnableProperty
// Apple's own side-loading: if the entry names an enable property and it reads 1 on
// the device, the image is read from the device property called <name>.
//
// Reimplemented with the same behaviour, plus:
//   * every request is logged (name, size, where it came from) -> NVRAM renoirlab-fw
//   * the directory of the active type is listed once -> NVRAM renoirlab-fwdir
//   * images we provide ourselves (kRceFw, matched by name) take precedence.
// The live boot of 21:44 showed the PSP rejecting the directory's GC image
// ("CP MEC JT2 FW failed to load", TOS status 0xffff0006): the images in the
// directory are signed for other ASICs, Renoir's PSP needs Renoir's.
// ---------------------------------------------------------------------------
struct RceFwImage { const char *name; const uint8_t *data; uint32_t size; };
static const RceFwImage kRceFw[] = {
	{ nullptr, nullptr, 0 },   // filled in once the requested names are known
};
static char          gFwLog[1400];
static size_t        gFwLogLen;
static char          gFwDir[1400];
static volatile int  gFwCalls;
static volatile bool gFwDirDumped;

static void fwLogAppend(char *buf, size_t cap, size_t *len, const char *fmt, ...)
{
	if (*len >= cap - 1) return;
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(buf + *len, cap - *len, fmt, ap);
	va_end(ap);
	if (n > 0) *len += ((size_t)n < cap - *len) ? (size_t)n : cap - 1 - *len;
}

static void fwDumpDirectory(const uint8_t *dir, uint32_t type)
{
	size_t len = 0;
	fwLogAppend(gFwDir, sizeof(gFwDir), &len, "type=%u ", type);
	if (type > 8) return;
	const uint8_t *slot = dir + type * 24 + 4;
	uint32_t count = *(const uint32_t *)slot;
	const uint8_t *const *entries = *(const uint8_t *const *const *)(slot + 0xc);
	fwLogAppend(gFwDir, sizeof(gFwDir), &len, "n=%u ", count);
	for (uint32_t i = 0; entries && i < count && i < 96; i++) {
		const uint8_t *e = entries[i];
		if (!e) continue;
		const char *nm = *(const char *const *)e;
		fwLogAppend(gFwDir, sizeof(gFwDir), &len, "%s:%x%s;", nm ? nm : "?",
		            *(const uint32_t *)(e + 8), *(const void *const *)(e + 0x18) ? "+sl" : "");
	}
}

extern "C" uint8_t rceGetIpFw(uint8_t *self, const char *name, uint8_t *info)
{
	typedef const uint8_t *(*LookupFn)(const void *, uint32_t, const char *);
	typedef uint32_t (*PropSizeFn)(void *, const char *);
	typedef uint32_t (*PropReadFn)(void *, const char *, void *, uint32_t);

	gFwCalls++;
	if (!self || !name || !info) return 0;
	void    *buf     = *(void **)info;
	uint32_t bufSize = *(uint32_t *)(info + 8);

	for (unsigned i = 0; i < sizeof(kRceFw) / sizeof(kRceFw[0]); i++) {
		if (!kRceFw[i].name || strcmp(kRceFw[i].name, name)) continue;
		if (kRceFw[i].size > bufSize) {
			fwLogAppend(gFwLog, sizeof(gFwLog), &gFwLogLen, "%s:R%x>%x;", name, kRceFw[i].size, bufSize);
			return 0;
		}
		memcpy(buf, kRceFw[i].data, kRceFw[i].size);
		*(uint32_t *)(info + 0xc) = kRceFw[i].size;
		fwLogAppend(gFwLog, sizeof(gFwLog), &gFwLogLen, "%s:R%x;", name, kRceFw[i].size);
		return 1;
	}

	const uint8_t *dir = *(const uint8_t **)(self + 0x970);
	uint32_t type = *(uint32_t *)(self + 0x968);
	if (!dir) { fwLogAppend(gFwLog, sizeof(gFwLog), &gFwLogLen, "%s:nodir;", name); return 0; }
	if (!gFwDirDumped) { gFwDirDumped = true; fwDumpDirectory(dir, type); }

	const uint8_t *e = HWFN(LookupFn, 0x462bd00ULL)(dir, type, name);
	if (!e) { fwLogAppend(gFwLog, sizeof(gFwLog), &gFwLogLen, "%s:none;", name); return 0; }

	void *dev = *(void **)(self + 8);
	const char *slProp = *(const char *const *)(e + 0x18);
	if (slProp && HWFN(PropSizeFn, 0x462fb00ULL)(dev, slProp) < 9) {
		uint64_t flag = 0;
		HWFN(PropReadFn, 0x462fab0ULL)(dev, slProp, &flag, 8);
		if (flag == 1) {
			const char *eName = *(const char *const *)e;
			uint32_t want = HWFN(PropSizeFn, 0x462fb00ULL)(dev, eName);
			if (bufSize < want) return 0;
			uint32_t got = HWFN(PropReadFn, 0x462fab0ULL)(dev, eName, buf, want);
			*(uint32_t *)(info + 0xc) = got;
			fwLogAppend(gFwLog, sizeof(gFwLog), &gFwLogLen, "%s:S%x;", name, got);
			return (got && got == want) ? 1 : 0;
		}
	}

	uint32_t size = *(const uint32_t *)(e + 8);
	if (size > bufSize) {
		fwLogAppend(gFwLog, sizeof(gFwLog), &gFwLogLen, "%s:D%x>%x;", name, size, bufSize);
		return 0;
	}
	memcpy(buf, *(const void *const *)(e + 0x10), size);
	*(uint32_t *)(info + 0xc) = size;
	fwLogAppend(gFwLog, sizeof(gFwLog), &gFwLogLen, "%s:D%x;", name, size);
	return 1;
}

static bool patchGetIpFw(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t stock[16] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56,
		0x41, 0x55, 0x41, 0x54, 0x53, 0x50, 0x48, 0x89
	};
	return rcePatchJump(collectionBase + 0x462e200ULL, stock, sizeof(stock),
	                    (void *)(uintptr_t)&rceGetIpFw, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// PSP firmware loading: psp_np_fw_load_service (HWLibs 0x45d2095).
//
//   int psp_np_fw_load_service(psp, req)   req: +0x0 u32 psp fw type | +0x8 src | +0x10 u32 size
// copies the image into the PSP's 1 MiB private buffer (psp+0xb48 CPU, psp+0xb38 GPU)
// and submits LOAD_IP_FW (cmd 6) with the standard psp_gfx_fw_type. The live boot of
// 21:53 failed here: TOS status 0xffff0006 on type 6 (CP_MEC_ME2, a Vega-only type:
// "CP-MEC Jump Table 2  VG" in the PSP interface), and the GC images the Vega10 path
// carries are signed for other ASICs anyway.
//
// Hook: serve Renoir's images (linux-firmware, cut like amdgpu does for PSP loading,
// see tools/gen-fw.py) by fw type; skip the Vega-only types (6 MEC2 JT, 7 RLC_V,
// 10 SDMA1) and SMU (18, loaded by the platform on APUs) with success, as the Linux
// driver does on Renoir (no MEC2/MEC2_JT, one SDMA). Every load is logged with the
// PSP result -> NVRAM renoirlab-np.
//
// The original is reached through a trampoline holding its 12-byte prologue
// (push rbp; mov rbp,rsp; push r15; push r14; push r13; push r12), continuing at
// 0x45d20a1 (push rbx).
// ---------------------------------------------------------------------------
struct RcePspImage { uint32_t type; const char *label; const uint8_t *data; uint32_t size; };
#include "renoir_fw.inc"

// HWLibs' ucode ids are its own (translated to psp_gfx_fw_type at submission; see the
// strings of psp_np_fw_load's error table). Measured on the 06:59 boot from the list
// psp_np_fw_load walks, by image size: 2 CE 0x2380, 3 PFP 0x5380, 4 ME 0x4380,
// 5 MEC JT1 0x380, 6 MEC JT2 0x380, 7 MEC1 0x41290, 11 RLC_G 0x4200, 12 SDMA0 0x4300,
// 35 (0x1cf88, kept). With Apple's own images the PSP accepted all but 6 (MEC JT2,
// Vega-only); 8 is MEC2. Linux loads neither MEC2 nor MEC2 JT on Renoir.
static bool rceSkipUcode(uint32_t id) { return id == 6 || id == 8; }

static bool gAppleFw;   // -rceAppleFw: keep HWLibs' own images, only skip 6/8

static const RcePspImage *rceRenoirImage(uint32_t id)
{
	if (gAppleFw) return nullptr;
	const char *label = nullptr;
	switch (id) {
	case 2:  label = "ce";     break;
	case 3:  label = "pfp";    break;
	case 4:  label = "me";     break;
	case 5:  label = "mec_jt"; break;
	case 7:  label = "mec";    break;
	case 11: label = "rlc_g";  break;
	case 12: label = "sdma0";  break;
	default: return nullptr;
	}
	for (unsigned i = 0; i < sizeof(kRnPspImages) / sizeof(kRnPspImages[0]); i++)
		if (!strcmp(kRnPspImages[i].label, label)) return &kRnPspImages[i];
	return nullptr;
}

extern "C" uint64_t gNpFwCont;
uint64_t gNpFwCont;
extern "C" int rcePspNpFwLoadOrig(void *psp, void *req);
__asm__(
	".text\n"
	".globl _rcePspNpFwLoadOrig\n"
	"_rcePspNpFwLoadOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %r13\n"
	"	pushq %r12\n"
	"	jmpq *_gNpFwCont(%rip)\n");

static char          gNpLog[1400];
static size_t        gNpLogLen;
static volatile int  gNpCalls;

extern "C" int rcePspNpFwLoad(uint8_t *psp, uint8_t *req)
{
	gNpCalls++;
	uint32_t type = *(uint32_t *)req;
	uint32_t size = *(uint32_t *)(req + 0x10);

	if (rceSkipUcode(type)) {
		fwLogAppend(gNpLog, sizeof(gNpLog), &gNpLogLen, "s%u:skip;", type);
		return 0;
	}
	if (const RcePspImage *img = rceRenoirImage(type)) {
		uint8_t local[0x18];
		memcpy(local, req, sizeof(local));
		*(const void **)(local + 8) = img->data;
		*(uint32_t *)(local + 0x10) = img->size;
		int r = rcePspNpFwLoadOrig(psp, local);
		fwLogAppend(gNpLog, sizeof(gNpLog), &gNpLogLen, "s%u:%x>%x:%d;", type, size, img->size, r);
		return r;
	}
	int r = rcePspNpFwLoadOrig(psp, req);
	fwLogAppend(gNpLog, sizeof(gNpLog), &gNpLogLen, "%u:%x:orig:%d;", type, size, r);
	return r;
}

// The bulk loader that actually ran on the 22:16 boot is psp_np_fw_load (0x45d1634):
// it walks the PSP object's own ucode list and submits LOAD_IP_FW per entry:
//   psp+0x34a0            u32 entry count (<= 54)
//   psp+0x2c0c + i*0x28   entry: +0x0 u32 psp fw type, +0xc src, +0x14 u32 size
//   psp+0x34a4 + i*4      u32 load flag (1 = load)
// Hook its entry: rewrite each entry to Renoir's image for that type (and clear the
// load flag of the Vega-only / SMU types), then run the original through a trampoline
// (same 12-byte prologue, continuing at 0x45d1640).
extern "C" uint64_t gNpAllCont;
uint64_t gNpAllCont;
extern "C" int rcePspNpFwLoadAllOrig(void *psp);
__asm__(
	".text\n"
	".globl _rcePspNpFwLoadAllOrig\n"
	"_rcePspNpFwLoadAllOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %r13\n"
	"	pushq %r12\n"
	"	jmpq *_gNpAllCont(%rip)\n");

static volatile int gNpAllCalls;
static volatile int gNpAllResult = -1;

extern "C" int rcePspNpFwLoadAll(uint8_t *psp)
{
	gNpAllCalls++;
	uint32_t count = *(uint32_t *)(psp + 0x34a0);
	fwLogAppend(gNpLog, sizeof(gNpLog), &gNpLogLen, "n=%u|", count);
	for (uint32_t i = 0; i < count && i < 54; i++) {
		uint8_t  *e    = psp + 0x2c0c + i * 0x28;
		uint32_t *flag = (uint32_t *)(psp + 0x34a4 + i * 4);
		uint32_t  type = *(uint32_t *)e;
		uint32_t  size = *(uint32_t *)(e + 0x14);
		if (rceSkipUcode(type)) {
			fwLogAppend(gNpLog, sizeof(gNpLog), &gNpLogLen, "%u:%x:f%u>0;", type, size, *flag);
			*flag = 0;
			continue;
		}
		if (const RcePspImage *img = rceRenoirImage(type)) {
			*(const void **)(e + 0xc) = img->data;
			*(uint32_t *)(e + 0x14)   = img->size;
			fwLogAppend(gNpLog, sizeof(gNpLog), &gNpLogLen, "%u:%x>%x:f%u;", type, size,
			            img->size, *flag);
		} else {
			fwLogAppend(gNpLog, sizeof(gNpLog), &gNpLogLen, "%u:%x:keep:f%u;", type, size, *flag);
		}
	}
	int r = rcePspNpFwLoadAllOrig(psp);
	gNpAllResult = r;
	fwLogAppend(gNpLog, sizeof(gNpLog), &gNpLogLen, "|r=%d;", r);
	return r;
}

static bool patchPspNpFwLoadAll(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t stock[16] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56,
		0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xEC
	};
	gNpAllCont = collectionBase + 0x45d1640ULL;
	return rcePatchJump(collectionBase + 0x45d1634ULL, stock, sizeof(stock),
	                    (void *)(uintptr_t)&rcePspNpFwLoadAll, dbg, dbgLen);
}

static bool patchPspNpFwLoad(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t stock[16] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56,
		0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xEC
	};
	gNpFwCont = collectionBase + 0x45d20a1ULL;
	return rcePatchJump(collectionBase + 0x45d2095ULL, stock, sizeof(stock),
	                    (void *)(uintptr_t)&rcePspNpFwLoad, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// Accelerator engines (AMDRadeonX5000, collection vmaddr 0x431e000; offsets below are
// from the KDK binary of the same build, bytes verified identical in the collection).
//
// AMDVega10Hardware::allocateHWEngines (0x6f870) creates Vega10's engine set into the
// hardware's engine array (hw+0x3b8 + i*8, 11 slots): GFX9 PM4 [0], SDMA [1], SDMA [2],
// UVD7 [5], VCE4 [7]. Renoir has one SDMA and VCN instead of UVD/VCE; with TTL now up
// (07:08 boot: "TTL::initialize() Completed successfully", "CWSR is enabled") the next
// engine init fails and configureDevice returns false silently. initializeHWEngines,
// powerUp/powerOff/start/stopHWEngines all skip empty slots, so build only what Renoir
// has: after SDMA0 is stored, return true.
//   0x6f8c0: mov edi,0x250 (SDMA1 alloc)  ->  mov al,1 ; jmp 0x6f928 (epilogue)
// ---------------------------------------------------------------------------
// Fuente: apple/SystemKernelExtensions-25G342.kc (build 25G342, solo analisis local), comandos LC_FILESET_ENTRY vistos con `otool -l`.
static const uint64_t kX5000Vmaddr = 0x431e000ULL;

static bool gNoEng;    // -rceNoEng: leave Vega10's engine set (previous behaviour)
static bool gNoSdma;   // -rceNoSdma: GFX engine only, no SDMA at all
static bool gNoAsic;   // -rceNoAsic: keep Apple's family/revision/memory-type values
static bool gNoFbGuard; // -rceNoFbGuard: do not hook AmdRadeonController::powerUp
static bool gNoAccProbe; // -rceNoAccProbe: do not hook the accelerator phase functions
static bool gAccProbe;   // -rceAccProbe: opt-in hooks on start/configureDevice/stop only
static bool gAccProbeAll; // -rceAccProbeAll: also the 9 inner phase hooks (risky)

static bool patchAcceleratorEngines(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoEng) { snprintf(dbg, dbgLen, "off"); return true; }
	static const uint8_t stock[5] = { 0xBF, 0x50, 0x02, 0x00, 0x00 };
	static const uint8_t repl[5]  = { 0xB0, 0x01, 0xEB, 0x64, 0x00 };
	// GFX only: the first SDMA alloc at 0x6f89f (mov edi,0x250; call new) becomes
	// mov al,1 ; jmp 0x6f928 (rel32 0x82 from 0x6f8a6)
	static const uint8_t stockS[7] = { 0xBF, 0x50, 0x02, 0x00, 0x00, 0xE8, 0x0F };
	static const uint8_t replS[7]  = { 0xB0, 0x01, 0xE9, 0x82, 0x00, 0x00, 0x00 };
	// verify the surrounding code too: prologue of allocateHWEngines
	static const uint8_t prologue[8] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x56, 0x53, 0x48 };
	const volatile uint8_t *f = (const volatile uint8_t *)(uintptr_t)(collectionBase + kX5000Vmaddr + 0x6f870ULL);
	for (unsigned i = 0; i < sizeof(prologue); i++)
		if (f[i] != prologue[i]) { snprintf(dbg, dbgLen, "x5k-prologue@%u", i); return false; }
	if (gNoSdma)
		return rcePatchBytes(collectionBase + kX5000Vmaddr + 0x6f89fULL, stockS, replS, sizeof(stockS), dbg, dbgLen);
	if (!rcePatchBytes(collectionBase + kX5000Vmaddr + 0x6f8c0ULL, stock, repl, sizeof(stock), dbg, dbgLen))
		return false;
	// AMDRTHardware::getHWChannel (0x5e61c) maps SDMA channels to engine slot (idx&1)+1,
	// alternating SDMA0/SDMA1; Renoir only has SDMA0 (slot 1), so odd channels got NULL and
	// createAccelChannels panicked. 0x5e655: andl $1,%ebx ; incl %ebx  ->  movl $1,%ebx
	static const uint8_t stockC[5] = { 0x83, 0xE3, 0x01, 0xFF, 0xC3 };
	static const uint8_t replC[5]  = { 0xBB, 0x01, 0x00, 0x00, 0x00 };
	return rcePatchBytes(collectionBase + kX5000Vmaddr + 0x5e655ULL, stockC, replC, sizeof(stockC), dbg, dbgLen);
}

// AMDRadeonX5000_AMDGraphicsAccelerator::start (0xdc2) on failure calls stop(), which frees
// and NULLs the state-trace object at this+0x1ea0; the tail at 0x1486 then reloads it and
// dereferences it -> panic. Skip the recording: movl %r15d,%eax ; jmp 0x1511 (epilogue).
// ---------------------------------------------------------------------------
// No UVD on Renoir (2026-12-08, boot 16:22: stop-in p:1f10=1 19f8=0).
// Our engine patch stops Vega10::allocateHWEngines after SDMA0, so hw slot 5 (UVD7,
// hw+0x3e0) stays NULL. GFX9Hardware::setupAndInitializeHWCapabilities still sets the
// "has UVD" capability (hw+0xb4 = caps+0x84) at 0x63322, so accelerator start asks
// getHWChannel(5), gets NULL and fails (0x11f6 -> 0x13ac).
//  a) 0x63322 movb %al,0xb4(%rbx) -> 6-byte nop: capability stays 0 (object is zeroed),
//     also covers Vega10VideoContext::contextStart (0x3dc53).
//  b) start 0x1121 je 0x11c9 -> jmp 0x123e: skip the UVD/VCN renderer-id channel lookup.
// Escape: -rceUvdCap.
static bool gUvdCap;
static bool patchNoUvdCap(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gUvdCap) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t s1[8] = { 0xB0, 0x01, 0x88, 0x83, 0xB4, 0x00, 0x00, 0x00 };
	static const uint8_t r1[8] = { 0xB0, 0x01, 0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00 };
	if (!rcePatchBytes(x + 0x63320ULL, s1, r1, sizeof(s1), dbg, dbgLen)) return false;
	static const uint8_t s2[6] = { 0x0F, 0x84, 0xA2, 0x00, 0x00, 0x00 };
	static const uint8_t r2[6] = { 0xE9, 0x18, 0x01, 0x00, 0x00, 0x90 };
	return rcePatchBytes(x + 0x1121ULL, s2, r2, sizeof(s2), dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// Display ASIC caps for Renoir (2026-12-08, panic 16:36: WindowServer -> FB powerUp ->
// startInterrupts -> DC 0x1d4418 reads NULL+0xc).
// AmdAppleCailServices::isAsicCapEnabled looks the chip up in CAIL_ASIC_CAPS_TABLE
// (FB +0x2b42c0, 507 x 0x28: family, deviceId, revNo, emuRevNo, pciRev|-1, pad,
// caps bitmap *, name *). The table has SI/CI/VI/AI/NV only, no RV (0x8E): no caps ->
// DC version flags (+0x74, set at 0x1d5fd3) stay 0 -> 0x1cee8a returns NULL -> panic.
// DC's own RV path: caps 0x148 (AI) + 0x53 (APU) + emuRev in [0x91,0xFF) (0x1e14fe)
// -> flags 0x44|0x2|0x180. So entry 0 (Tahiti 0x6798) becomes
// {0x8E, 0x1636, 0, 0x91, -1} -> our bitmap = Vega10 caps (FB +0x2883c0) | bit 0x53.
// Escape: -rceNoDcCaps.
static bool gNoDcCaps;
static uint32_t gRenoirCaps[16];
// 16:50: writing the table (FB __DATA) made the FB fail to load (0xdc00800c). Instead,
// replace findDeviceAsicCaps (FB 0x1cd790, only caller isAsicCapEnabled 0x1cdb9f) with
// an equivalent lookup that first recognises Renoir. Nothing in FB data is written.
//   callbacks: +0x10 caps* (out) | +0x18 deviceId | +0x1c revNo | +0x20 family |
//              +0x24 emulatedRevNo | +0x2b pciRevisionId (u8)
static uint64_t gDcCapsTable; // FB + 0x2b42c0, 507 entries of 0x28
extern "C" bool rceFindDeviceAsicCaps(uint8_t *cb)
{
	uint32_t fam = *(uint32_t *)(cb + 0x20), dev = *(uint32_t *)(cb + 0x18);
	uint32_t rev = *(uint32_t *)(cb + 0x1c), emu = *(uint32_t *)(cb + 0x24);
	int32_t prev = cb[0x2b];
	if (fam == 0x8E && dev == 0x1636) { *(uint64_t *)(cb + 0x10) = (uint64_t)(uintptr_t)gRenoirCaps; return true; }
	const uint8_t *t = (const uint8_t *)(uintptr_t)gDcCapsTable;
	for (unsigned i = 0; i < 507; i++) {
		const uint8_t *e = t + i * 0x28;
		if (*(const uint32_t *)e != fam || *(const uint32_t *)(e + 4) != dev) continue;
		if (*(const uint32_t *)(e + 0xc) != emu || *(const uint32_t *)(e + 8) != rev) continue;
		int32_t r = *(const int32_t *)(e + 0x10);
		if (r != -1 && r != prev) continue;
		*(uint64_t *)(cb + 0x10) = *(const uint64_t *)(e + 0x18);
		return true;
	}
	for (unsigned i = 0; i < 507; i++) {
		const uint8_t *e = t + i * 0x28;
		if (*(const uint32_t *)e != fam) continue;
		if (*(const uint32_t *)(e + 0xc) != emu && *(const uint32_t *)(e + 8) != rev) continue;
		*(uint64_t *)(cb + 0x10) = *(const uint64_t *)(e + 0x18);
		return true;
	}
	return false;
}

static bool patchDcAsicCaps(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoDcCaps) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t fb = collectionBase + kFbCollectionVmaddr;
	const volatile uint32_t *vega = (const volatile uint32_t *)(uintptr_t)(fb + 0x2883c0ULL);
	if (vega[0] != 0x00800005U) { snprintf(dbg, dbgLen, "vegacaps=0x%x", vega[0]); return false; }
	for (unsigned i = 0; i < 16; i++) gRenoirCaps[i] = vega[i];
	gRenoirCaps[0x53 / 32] |= 1u << (0x53 % 32);
	gDcCapsTable = fb + 0x2b42c0ULL;
	if (*(const volatile uint32_t *)(uintptr_t)gDcCapsTable != 0x6E) { snprintf(dbg, dbgLen, "table?"); return false; }
	static const uint8_t stock[12] = { 0x55, 0x48, 0x89, 0xE5, 0x53, 0x50, 0x8B, 0x4F, 0x20, 0x31, 0xD2, 0x48 };
	return rcePatchJump(fb + 0x1cd790ULL, stock, sizeof(stock), (void *)(uintptr_t)&rceFindDeviceAsicCaps, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// endVMPTUpdate trap (2026-12-08, panic 16:52: first command buffer from SecurityAgent ->
// AMDHWVMM::endVMPTUpdate+0x13 derefs vmm+0x28 == NULL). vmm+0x28 is created by
// AMDHWVMM::setMemoryAllocationsEnabled(true) (0x57b28), reached only from
// AMDGraphicsAccelerator::powerUpHW (0x4572) after Vega10Hardware::powerUp succeeds.
// Hook 0x58aa8 (after the refcount decrement): if vmm+0x28 is NULL, panic with our
// diagnostic instead of Apple's blind page fault.
extern "C" uint64_t gEndVmptCont;
uint64_t gEndVmptCont;
extern "C" void rceEndVmpt(void);
extern "C" __attribute__((noreturn)) void rceVmptNullPanic(void *vmm);
// Survive mode (17:40): with vmm+0x28 NULL, skip the end-of-update work and return to the
// caller, so the boot lives long enough for the log capture; -rceVmptPanic panics instead.
static void accMark(const char *what);
static bool gVmptPanic;
static volatile int gVmptNulls;
extern "C" void rceVmptNull(void *vmm)
{
	if (gVmptPanic) rceVmptNullPanic(vmm);
	if (gVmptNulls++ == 0) {
		unsigned f = 0;
		if (gAccelObj) f = *(const volatile uint16_t *)((const volatile uint8_t *)gAccelObj + 0x1e90);
		char m[64]; snprintf(m, sizeof(m), "vmpt-null:f=0x%x", f); accMark(m);
	}
}
__asm__(
	".text\n"
	".globl _rceEndVmpt\n_rceEndVmpt:\n"
	"	cmpq $0, 0x28(%rdi)\n"
	"	je 1f\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %rbx\n pushq %rax\n movq %rdi, %rbx\n"
	"	movq 0x28(%rdi), %rdi\n"
	"	jmpq *_gEndVmptCont(%rip)\n"
	"1:	jmp _rceVmptNull\n");
static bool patchEndVmptTrap(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t stock[12] = { 0x55, 0x48, 0x89, 0xE5, 0x53, 0x50, 0x48, 0x89, 0xFB, 0x48, 0x8B, 0x7F };
	gEndVmptCont = x + 0x58ab5ULL;
	return rcePatchJump(x + 0x58aa8ULL, stock, sizeof(stock), (void *)(uintptr_t)&rceEndVmpt, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// One SDMA engine (2026-12-08, boot 17:20 dump: start ok, powerUpHWEngines ok,
// startHWEngines -> 0, powerUpHW -> 0, accflags 0x374).
// AMDHardware::startHWEngines (0x73174) starts hw+0x3c0[i] for i in 0..1 (SDMA0, SDMA1)
// and fails on a NULL slot; Renoir has one SDMA and our allocateHWEngines patch only
// creates SDMA0. Loop bound and the success test become 1:
//   0x73187 cmpq $0x2,%r9  -> cmpq $0x1,%r9 ; 0x731e6 cmpq $0x2,%r14 -> cmpq $0x1,%r14
// Derived from our own dump + Apple's code. Escape: -rceTwoSdma.
static bool gTwoSdma;
static bool patchStartOneSdma(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gTwoSdma) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t s1[4] = { 0x49, 0x83, 0xF9, 0x02 }, r1[4] = { 0x49, 0x83, 0xF9, 0x01 };
	static const uint8_t s2[4] = { 0x49, 0x83, 0xFE, 0x02 }, r2[4] = { 0x49, 0x83, 0xFE, 0x01 };
	if (!rcePatchBytes(x + 0x73187ULL, s1, r1, 4, dbg, dbgLen)) return false;
	return rcePatchBytes(x + 0x731e6ULL, s2, r2, 4, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// TTL engine-control probe (2026-12-08, boot 17:14: CAILMicroEngineControl
// _INITIALIZE_ENGINE [1,0] ret=0x2). HWLibs 0x47af22f(obj, req, out) ends in
// obj->vtbl-like pointer obj+0x14e0, installed per ASIC family. Hook its entry, record
// the collection-relative address of obj+0x14e0 and every non-zero return (first 6).
// Prologue: push rbp; mov rbp,rsp; push r15; push r14; push r12; push rbx; mov r14,rdx
extern "C" uint64_t gMecCont;
uint64_t gMecCont;
extern "C" uint64_t rceMecOrig(void *a, void *b, void *c);
__asm__(
	".text\n"
	".globl _rceMecOrig\n_rceMecOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r12\n pushq %rbx\n"
	"	movq %rdx, %r14\n"
	"	jmpq *_gMecCont(%rip)\n");
static void accMark(const char *what);
static volatile int gMecLogged, gMecErrs;
extern "C" uint64_t rceMec(void *obj, void *req, void *out)
{
	if (!gMecLogged && obj) {
		gMecLogged = 1;
		uint64_t f = *(const volatile uint64_t *)((const volatile uint8_t *)obj + 0x14e0);
		uint64_t g = *(const volatile uint64_t *)((const volatile uint8_t *)obj + 0x1188);
		char m[96];
		snprintf(m, sizeof(m), "mec:f14e0=%llx f1188=%llx", (unsigned long long)(f ? f - gHwBase : 0),
		         (unsigned long long)(g ? g - gHwBase : 0));
		accMark(m);
	}
	uint64_t r = rceMecOrig(obj, req, out);
	if ((uint32_t)r != 0 && gMecErrs < 6) {
		gMecErrs++;
		const volatile uint32_t *q = (const volatile uint32_t *)req;
		char m[96];
		snprintf(m, sizeof(m), "mec-err:r=%x q=%x,%x,%x,%x", (unsigned)r, q[0], q[1], q[2], q[3]);
		accMark(m);
	}
	return r;
}
static bool patchMecProbe(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t stock[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x53, 0x49 };
	gMecCont = collectionBase + 0x47af23dULL;
	return rcePatchJump(collectionBase + 0x47af22fULL, stock, sizeof(stock), (void *)(uintptr_t)&rceMec, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// SDMA engine control for Renoir (2026-12-08, boot 17:31: mec:f14e0=0x4808fc5,
// mec-err r=2 q=70,2,0,0). 0x4808fc5 sends our family (not 0x8D) to the generic
// 0x47fa4ca; there, request type 2 (SDMA) at 0x47fa530 requires obj+0x190 == 0x8D
// (AI) or returns 2; Vega10 (rev<0x14) and Vega20 (rev 0x28..0x31) both continue with
// esi=0, edi=1, edx=1 at 0x47fa598. Take that path without the family check:
//   0x47fa530: cmpl $0x8d,0x190(%r15) ; jne 0x47fa6cb   (17 bytes)
//           -> xorl %esi,%esi ; movl $1,%edi ; jmp 0x47fa83d (edx=1) ; nop x5
// Derived from our probe + Apple's HWLibs.
// 2026-12-08 18:20: OPT-IN only (-rceSdmaFam). Boot 17:43 hung the bus with it: type 2 is the
// SDMA0 *PAGE* queue (HWLibs reg table 0x63720d0: [inst][queue] = 0x12e0/0x1340/0x14e0/0x1540,
// i.e. SDMA0/1 GFX_RB_CNTL and PAGE_RB_CNTL). Superseded by patchNoSdmaPageQueue.
static bool gSdmaFam;
static bool patchSdmaFamily(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (!gSdmaFam) { snprintf(dbg, dbgLen, "off"); return true; }
	static const uint8_t stock[17] = { 0x41, 0x81, 0xBF, 0x90, 0x01, 0x00, 0x00, 0x8D, 0x00, 0x00, 0x00,
	                                   0x0F, 0x85, 0x8A, 0x01, 0x00, 0x00 };
	static const uint8_t repl[17]  = { 0x31, 0xF6, 0xBF, 0x01, 0x00, 0x00, 0x00, 0xE9, 0x01, 0x03, 0x00, 0x00,
	                                   0x90, 0x90, 0x90, 0x90, 0x90 };
	return rcePatchBytes(collectionBase + 0x47fa530ULL, stock, repl, sizeof(stock), dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// No SDMA PAGE queue on Renoir (2026-12-08 18:20, static, Apple binaries only).
// AMDGFX9SDMAEngine::allocateAndInitHWChannels (X5000 0x6cc08) makes 1 + (caps+0x8f & 1)
// queues; start (0x6cc8a) asks micro engine table 0xfa410 = {3,5,4,6}: SDMA0 GFX=3,
// SDMA0 PAGE=5. HWLibs CAILMicroEngineControl (0x4815d26 switch) maps 5 -> request type 2,
// which 0x47fa530 allows only for family 0x8D (Vega20) -> ret 2 ("Failed to start SDMA0").
// The bit comes from Vega10Hardware::setupAndInitializeHWCapabilities:
//   0x6f85e movl $0x1000001,0xbc(%rbx)   (hw+0xbf = caps+0x8f = 1)
// -> $0x0000001: SDMA keeps only its GFX ring; the other users of the bit (0x19e0e,
// 0x5098d, 0x5e64b, 0x6cef4) have a no-page-queue path. Escape: -rcePageQ.
static bool gPageQ;
static bool patchNoSdmaPageQueue(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gPageQ) { snprintf(dbg, dbgLen, "off"); return true; }
	static const uint8_t stock[10] = { 0xC7, 0x83, 0xBC, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01 };
	static const uint8_t repl[10]  = { 0xC7, 0x83, 0xBC, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00 };
	return rcePatchBytes(collectionBase + kX5000Vmaddr + 0x6f85eULL, stock, repl, sizeof(stock), dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// Ficha 0018: invalidacion correcta del hub GFX (revision de la ficha 0004).
// AMDGFX9SDMAChannel::writeVMInvalidateCommand 0x6c0da emite un bloque de 21 dwords por hub
// (hub0 GFX, hub1 MM); en el bloque GC, k[15] = POLL header 0x30000008 y k[16] = ACK << 2
// (0x2000+0x8b5..0x8c6). El SRBM write del SDMA al GC hub puede perderse en Renoir (snapshots
// 11:16/11:36 y ficha 0018 D4), asi que la invalidacion real se hace por CPU con el engine 17
// (ctxInvTlbMmio: RANGE_LO/HI k[2]/k[5], REQ k[8], esperado k[18], mascara k[19], lectura dummy
// de REQ, poll ACK; sin SEM en GFXHUB). El rewrite FUNC 3->0 de rceFixGcPolls se conserva aparte
// como anti-cuelgue del SDMA cuando la espera original vuelve con -rceGcInvWait. Escape propio
// -rceNoGfxInv apaga solo la invalidacion CPU de 0018 (no el rewrite ni la 0016).
// ---------------------------------------------------------------------------
static bool gGcInvWait;
static volatile uint32_t gGcPollFixed, gGcPollSeen;
static bool gNoGfxInv;                                   // -rceNoGfxInv
static volatile uint32_t gGfxInvOk, gGfxInvFail, gGfxInvSkip;
static volatile int gGfxInvCpu = -1;                     // -1 sin resolver, 0 off, 1 on
static void gfxInvCpuBlocks(uint32_t *dst, uint32_t n);
extern "C" uint64_t gVicCont;
uint64_t gVicCont;
extern "C" uint64_t rceVicOrig(void *t, uint32_t *dst, const void *range, const uint32_t *masks);
__asm__(
	".text\n"
	".globl _rceVicOrig\n_rceVicOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gVicCont(%rip)\n");
extern "C" unsigned rceFixGcPolls(uint32_t *dst, uint32_t n)
{
	unsigned fixed = 0;
	if (!dst || !n || n % 21) return 0;
	for (uint32_t b = 0; b < n; b += 21) {
		uint32_t *k = dst + b, reg = k[16] >> 2;
		if (k[15] == 0x30000008u && reg >= 0x2000u + 0x8b5u && reg <= 0x2000u + 0x8b5u + 17u) { k[15] = 0x00000008u; fixed++; }
	}
	return fixed;
}
extern "C" uint64_t rceVic(void *t, uint32_t *dst, const void *range, const uint32_t *masks)
{
	uint64_t n = rceVicOrig(t, dst, range, masks);
	if (dst) gfxInvCpuBlocks(dst, (uint32_t)n);
	if (dst && !gGcInvWait) {
		gGcPollSeen++;
		gGcPollFixed += rceFixGcPolls(dst, (uint32_t)n);
	}
	return n;
}
static bool patchGcInvWait(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t s12[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54 };
	gVicCont = x + 0x6c0daULL + 12;
	return rcePatchJump(x + 0x6c0daULL, s12, 12, (void *)(uintptr_t)&rceVic, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// SDMA trabado en el POLL del ACK de invalidación (ficha 0004, 2026-12-15, APROBADA).
// AMDGFX9SDMAChannel::writeVMProgramPacket (X5000 0x6bf50) copia 0x9c = 156 bytes = 39 dwords de la plantilla
// del canal y devuelve 0x27 (0x4b en el caso especial): 9 SRBM_WRITE + 2 POLL_REGMEM, y el último es FUNC 3 ("==")
// sobre GC 0x08bb = VM_INVALIDATE_ENG6_ACK con máscara 1<<vmid. Ese paquete NO lo construye
// writeVMInvalidateCommand (0x6c0da, 21 dwords por hub) y 39 % 21 != 0, así que rceFixGcPolls no lo trata.
// Se engancha 0x6bf50 y, después del original, se anula ese poll con la misma transformación (FUNC 3 -> 0) y el
// mismo rango de registro (GC 0x2000+0x8b5..0x2000+0x8c6, los 18 VM_INVALIDATE_ENGn_ACK) que usa rceFixGcPolls.
// Esta neutralizacion NO es la invalidacion del hub GFX: solo evita que el SDMA espere un ACK que puede perderse
// en el SRBM write al GC hub. La invalidacion real del hub GFX en el camino assignVMID la hace la ficha 0016 por
// CPU (ctxInvTlbMmio engine 17, bajo su lock) tras cada assignVMID; 0018 no añade llamada CPU aqui.
// Contadores: vmppoll=<reescritos>/<llamadas>. Off with -rceNoVmpPoll.
static bool gNoVmpPoll;
static volatile uint32_t gVmpPollSee, gVmpPollFix;
extern "C" uint64_t gVmpCont;
uint64_t gVmpCont;
extern "C" uint32_t rceVmpOrig(void *self, uint32_t *dst, const void *info);
__asm__(
	".text\n"
	".globl _rceVmpOrig\n_rceVmpOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %rbx\n subq $0x58, %rsp\n"
	"	jmpq *_gVmpCont(%rip)\n");
extern "C" uint32_t rceVmp(void *self, uint32_t *dst, const void *info)
{
	uint32_t n = rceVmpOrig(self, dst, info);
	if (dst && n && !gNoVmpPoll) {
		gVmpPollSee++;
		for (uint32_t i = 0; i + 5 < n; i++) {
			if ((dst[i] & 0xff) != 8) continue;              // SDMA_OP_POLL_REGMEM
			if (((dst[i] >> 28) & 7) != 3) continue;          // FUNC 3: ==
			uint32_t reg = dst[i + 1] >> 2;
			if (reg < 0x2000u + 0x8b5u || reg > 0x2000u + 0x8c6u) continue;
			dst[i] &= ~0x70000000u;                           // FUNC 0: siempre
			gVmpPollFix++;
		}
	}
	return n;
}
static bool patchVmpPoll(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoVmpPoll) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t x = collectionBase + kX5000Vmaddr;
	// Prólogo exacto: pushq %rbp; movq %rsp,%rbp; pushq %r15; pushq %r14; pushq %rbx; subq $0x58,%rsp
	// (13 bytes, continuación 0x6bf5d). El salto cubre 12; el byte 13 se verifica aparte.
	static const uint8_t s12[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x53, 0x48, 0x83, 0xEC };
	const volatile uint8_t *b13 = (const volatile uint8_t *)(uintptr_t)(x + 0x6bf50ULL + 12);
	if (b13[0] != 0x58) { snprintf(dbg, dbgLen, "b13=0x%02x", b13[0]); return false; }
	gVmpCont = x + 0x6bf50ULL + 13;
	return rcePatchJump(x + 0x6bf50ULL, s12, 12, (void *)(uintptr_t)&rceVmp, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// No GFXOFF (2026-12-09 11:25, MAP.md §1). Boot 11:13 stall snapshot: SDMA VMPT IB waits (POLL_REGMEM EQUAL) on GC hub
// invalidate ACK 0x28bb for mask 0xf002 but ACK = 0xf000 (VMID1 never acked) -> SDMA hang, gpuRestart, WindowServer
// watchdog. GFXOFF powers the GFX block (incl. its hub) down: Apple enters it via AMDRTHardware::enableGfxOff 0x5eb26
// (vtable +0x3f0; HWLibs handler +0x2a8 state 2), called from AMDRTHardware::hardwareDidStart 0x5ebce and from
// AMDGFX9Hardware::gfxOffTimerCallback 0x6532e after 50 ms without GFX access (SDMA never calls notifyGfxAccess).
// Patches (stock-verified): enableGfxOff first byte -> ret (void function); timer 0x6531f je -> jmp (never marks
// GFX as off, so notifyGfxAccess does not call disableGfxOff each time). Off with -rceGfxOff.
static bool gAllowGfxOff;
static bool patchNoGfxOff(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gAllowGfxOff) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t enStock[8] = { 0xF6, 0x87, 0xB8, 0x06, 0x02, 0x00, 0x01, 0x74 };
	static const uint8_t enRepl[8]  = { 0xC3, 0x87, 0xB8, 0x06, 0x02, 0x00, 0x01, 0x74 };
	static const uint8_t tmStock[3] = { 0x74, 0x13, 0xC6 };
	static const uint8_t tmRepl[3]  = { 0xEB, 0x13, 0xC6 };
	char d1[64], d2[64];
	bool a = rcePatchBytes(x + 0x5eb26ULL, enStock, enRepl, sizeof(enStock), d1, sizeof(d1));
	bool b = rcePatchBytes(x + 0x6531fULL, tmStock, tmRepl, sizeof(tmStock), d2, sizeof(d2));
	snprintf(dbg, dbgLen, "en=%s tm=%s", a ? "ok" : d1, b ? "ok" : d2);
	return a && b;
}

// ---------------------------------------------------------------------------
// SDMA reset without Vega10 SMU messages (2026-12-09 10:50, MAP.md §1).
// AMDGFX9SDMAEngine::reset 0x6d458: st = (this+0x18)->vtbl+0x308(); if st[5]&1 saveSmuFeatures (msgs 0x32/0x33),
// AMDHWEngine::reset 0x51818 (via AMDDMAHWEngine vtable symbol+0x1f8, verified in KDK), restoreSmuFeatures
// (msgs 0x2e/0x2f); returns 1 if the engine reset succeeded. Those are SMU9 (Vega10) ids; on Renoir's SMU12
// (smu_v12_0_ppsmc.h) 0x32 = SetSoftMaxSocclkByFreq, 0x33 = SetSoftMaxFclkByFreq, 0x2E = SoftReset (unsupported),
// 0x2F = SetGfxCGPG. No Apple/HWLibs path re-powers SDMA after a reset (SDMA is power-gated by default).
// Replacement: same control flow, no SMU9 messages, PowerUpSdma (0xE) before and after the engine reset.
// Counters: rst=<calls>/<calls where Apple would have sent the SMU9 msgs> pre/post=<last SMU responses>.
// Off with -rceNoSdmaRstFix. Also captures AMDHWMemory 'this' in initVRAMInfo 0x53382 (MAP.md §3: fields
// +0x40 total, +0x48 visible, +0x50 VRAM base, +0xa0 CPU base are unknown).
static bool gNoSdmaRstFix;
static volatile uint32_t gSdRst, gSdRstSmu, gSdRstPre = 0xdead, gSdRstPost = 0xdead;
static uint64_t gHwEngineReset;
static void *volatile gHwMem;
static volatile uint32_t *volatile gBar5;   // BAR5 MMIO, set by agpFixThread
static void sdmaRepower(volatile uint32_t *resp);   // defined after smuSendMsg
// v53 (despertar de suspension): tras suspender, SDMA0 queda apagado (ReadPos=0, WritePos=0x80) y la
// ventana AGP vuelve a su valor de reset. Apple rehace powerUpHWEngines al despertar (rceEngPwr):
// ahi reponemos PowerUpSdma y la ventana AGP, y agpFixThread vigila el despertar sin tocar MMIO en reposo.
static bool gNoWakeFix;                          // -rceNoWakeFix
static volatile uint64_t gBar5Len;               // longitud del mapa BAR5 en dwords
static volatile uint32_t gAgpTop, gAgpBot;       // ventana AGP calculada por agpFixThread
static volatile uint32_t gWakeCalls, gWakeSeq, gWakeT, gWakeResp, gWakeRew;
static volatile uint32_t gWakePre[8], gWakePost[8];
static volatile int gSleeping;
// ficha 0036: sonda -rceReposoProbe (OFF por defecto). En las rutas calientes SOLO incrementos atomicos y el
// mach_absolute_time de la primera vez; la publicacion la hace reposoProbeThread (sin log/locks/NVRAM/MMIO aqui).
static bool gReposoProbe;
static bool gSleepNoBlock;                 // -rceNoSleepNoBlock lo apaga (ficha 0037; ON por defecto)
static volatile uint32_t gRepCntCf[12];
static volatile uint64_t gRepFirstCf[12];
static volatile uint32_t gRepCntCtxRep, gRepCntCtxSleep, gRepCntGate, gRepCntGateSleep;
static volatile uint64_t gRepFirstCtxRep, gRepFirstCtxSleep, gRepFirstGate, gRepFirstGateSleep;
static volatile uint64_t gRepWillTicks;
enum { RP_S_IH, RP_S_TLB, RP_S_HDMI, RP_S_DSP1, RP_S_DSP2, RP_S_FIX, RP_S_VBL, RP_S_TXN1, RP_S_TXN2, RP_S_PAN,
       RP_S_PTX, RP_S_PDC, RP_S_PMB, RP_S_CP, RP_S_TS, RP_S_TSW, RP_S_TSB, RP_S_IRQ, RP_S_WK, RP_S_WKR, RP_S_WP,
       RP_S_N };
static volatile uint32_t gRepCntSite[RP_S_N];
static volatile uint64_t gRepFirstSite[RP_S_N];
static inline void repHit(volatile uint32_t *c, volatile uint64_t *f)
{
	if (!gReposoProbe) return;
	uint32_t n = __atomic_add_fetch(c, 1u, __ATOMIC_RELAXED);
	if (n == 1u) __atomic_store_n(f, mach_absolute_time(), __ATOMIC_RELAXED);
}
static inline void repSite(unsigned s) { repHit(&gRepCntSite[s], &gRepFirstSite[s]); }
// v58: -rceNoPmWake apaga todo lo de energia SMU; -rceNoPmClk solo el SetHardMinGfxClk. gWakeEpoch pasa a 1 en
// el primer despertar (boot = 0, sin cambios). Con GFXOFF activo no se leen registros GC (0x2000-0x34BF y
// 0xA000-0xFFFF; el DCN 0x34C0+ es otro IP) hasta confirmar estado==2 (SMUIO 0x168C8, fuera de GC).
static bool gNoPmWake, gNoPmClk;
static volatile int gWakeEpoch;
#define PM_GFXOFF_REG_EARLY (0x16800 + 0xC8)
static inline bool isGcAddr(uint32_t a) { return (a >= 0x2000 && a < 0x34C0) || (a >= 0xA000 && a <= 0xFFFF); }
static inline bool gcReadable(volatile uint32_t *r)
{
	if (gNoPmWake || gNoWakeFix || !gWakeEpoch) return true;
	return ((r[PM_GFXOFF_REG_EARLY] >> 1) & 3u) == 2;
}
// v54: tras despertar, el enable del IH (x6kfb 0x1e1bf4) lee ring+0xe4 bit1 para poner WPTR_WRITEBACK en
// IH_RB_CNTL y programar IH_RB_WPTR_ADDR; rceIhGp lo borra, asi que en la reactivacion queda a 0 y las
// interrupciones no llegan. Recordamos los rings a los que se lo borramos y, si se reactiva uno,
// lo reponemos (y la ventana AGP, antes y despues) antes del enable original.
static void *volatile gIhRingTab[3];
static volatile uint32_t gIhReEn, gIhEn[5];
static volatile int gWakePoll;
// Reescribe la ventana AGP de ambos hubs (misma condicion y orden que el hilo de arranque).
// Devuelve cuantos hubs reescribio; mask (opcional) marca cuales. Salta el hub si lee 0xffffffff.
static unsigned agpApply(volatile uint32_t *r, uint32_t top, uint32_t bot, unsigned *mask = nullptr)
{
	static const uint32_t hubs[2] = { 0x1A82e, 0x2982 };   // AGP_TOP de cada hub
	unsigned n = 0;
	for (unsigned h = 0; top && h < 2; h++) {
		uint32_t b = hubs[h];
		if (h == 1 && !gcReadable(r)) continue;     // v58: hub GFX = registros GC
		uint32_t fl = r[b - 2];
		if (fl == 0 || fl == 0xffffffff) continue;
		if (r[b] != top || r[b + 1] != bot || r[b + 2] != 0 || r[b + 3] != (bot << 6)) {
			r[b + 2] = 0;          // AGP_BASE
			r[b + 1] = bot;        // AGP_BOT
			r[b] = top;            // AGP_TOP
			r[b + 3] = bot << 6;   // SYSTEM_APERTURE_LOW (>>18 units)
			n++;
			if (mask) *mask |= 1u << h;
		}
	}
	return n;
}
extern "C" uint64_t rceSdmaReset(void *self, uint32_t ring, uint32_t *out)
{
	gSdRst++;
	void *obj = *(void **)((uint8_t *)self + 0x18);
	typedef uint8_t *(*GetFn)(void *);
	uint8_t *st = obj ? ((GetFn)(*(void ***)obj)[0x308 / 8])(obj) : nullptr;
	if (st && (st[5] & 1)) gSdRstSmu++;
	sdmaRepower(&gSdRstPre);
	typedef uint64_t (*RstFn)(void *, uint32_t, uint32_t *);
	uint8_t ok = (uint8_t)((RstFn)gHwEngineReset)(self, ring, out);
	sdmaRepower(&gSdRstPost);
	return ok ? 1 : 0;
}
extern "C" uint64_t gHmInitCont;
uint64_t gHmInitCont;
extern "C" uint64_t rceHmInitOrig(void *self);
__asm__(
	".text\n"
	".globl _rceHmInitOrig\n_rceHmInitOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r14\n pushq %rbx\n subq $0x50, %rsp\n movq %rdi, %rbx\n"
	"	jmpq *_gHmInitCont(%rip)\n");
extern "C" uint64_t rceHmInit(void *self)
{
	uint64_t r = rceHmInitOrig(self);
	gHwMem = self;
	return r;
}
static bool patchSdmaResetFix(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t rst[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x53, 0x50, 0x49, 0x89 };
	static const uint8_t hwr[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54 };
	static const uint8_t hmi[14] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x56, 0x53, 0x48, 0x83, 0xEC, 0x50, 0x48, 0x89, 0xFB };
	const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)(x + 0x51818);
	for (unsigned k = 0; k < 12; k++) if (t[k] != hwr[k]) { snprintf(dbg, dbgLen, "stock 51818"); return false; }
	char d[64];
	gHmInitCont = x + 0x53382ULL + 14;
	bool hm = rcePatchJump(x + 0x53382ULL, hmi, 14, (void *)(uintptr_t)&rceHmInit, d, sizeof(d));
	if (gNoSdmaRstFix) { snprintf(dbg, dbgLen, "rst=off hm=%s", hm ? "ok" : d); return hm; }
	gHwEngineReset = x + 0x51818ULL;
	char d2[64];
	bool rs = rcePatchJump(x + 0x6d458ULL, rst, 12, (void *)(uintptr_t)&rceSdmaReset, d2, sizeof(d2));
	snprintf(dbg, dbgLen, "rst=%s hm=%s", rs ? "ok" : d2, hm ? "ok" : d);
	return rs && hm;
}

// ---------------------------------------------------------------------------
// ficha 0049: sonda de SOLO LECTURA "quien pide los 27 525 120 B de X5000" (boot-arg -rce49; sin el, nada de esto se instala).
// Siete enganches (E7 anadido en la ficha 0050) con trampolin "Orig" (repite el prologo exacto y salta a prologo+len); los wrappers llaman siempre al original con
// los mismos argumentos y devuelven su rax sin tocarlo. Sin IOLog/locks/alloc en los wrappers: solo __atomic_* y arreglos estaticos.
// Un hilo (p49Thread) publica en IGPU cada 2 s si algo cambio (sin NVRAM). Todo little-endian.
//   E1 X5000 0x53d94 AMDHWMemory::allocateLargeBlocks   E2 X5000 0x39cc6 AMDAccelVidMemory::allocPhysical
//   E3 X5000 0x5750  allocateGlobalTempBuffer            E4 X5000 0x5401a AMDHWMemory::reserve
//   E5 IOAccelF2 0x277ba IOAccelResource2::fallback      E6 IOAccelF2 0x27486 prepareInTaskWithOption
//   E7 IOAccelF2 0x52754 IOAccelMemoryMap::prepare (ficha 0050; 13 B copiados, salto a 0x52761)
// E5-E7 se instalan en patch49InstallAcc(), justo antes de gAccPatchesDone (el acelerador de X5000 espera ese flag), esperando
// (max 8 s, sondeo de 20 ms, solo con -rce49) a que el resumen de kexts tenga IOAcceleratorFamily2. Sin base: estado 2 y no se toca nada.
// Propiedades:
//  renoirlab-0049-state : u64[9] = [0..5] estado E1..E6 (0 no pedido, 1 puesto, 2 bytes distintos/sin base), [6] base X5000,
//                         [7] base IOAccelF2 (0 si no aparecio), [8] estado E7 (ficha 0050; antes u64[8], posiciones 0..7 sin cambios).
//  renoirlab-0049-cnt   : u64[P49_N] en el orden del enum P49C_* (abajo).
//  renoirlab-0049-lb    : n registros de 192 B (E1, fallos de 27525120 B; max 64): u64 t(mach_absolute_time) | u32 seq (1..) | u32 pid |
//                         char name[16] | u64 size, align, limit(r8) | u32 orig, type | u64 d0([this+0xd0]), d8([+0xd8]), e8([+0xe8]) (antes) |
//                         u32 marcas (bit0: hilo dentro de E3; bit1: fallo previo y e8<=size y d8<=size) | u32 0 | u64 chain[12] (retornos).
//                         Ficha 0050: el registro pasa de 144 a 192 B (chain 6 -> 12; mismas comprobaciones de pila).
//  renoirlab-0049-ap    : n entradas de 32 B (E2, [this+0x40]==27525120; max 8): u32 flags([+0x128]), orig([+0x12c]), type([+0x130]), 0 | u64 llamadas, fallos.
//  renoirlab-0049-gtb   : u64 llamadas totales E3, n27, null27, nregs | 4 x {u64 llamador, u64 cuenta} | nregs x 80 B (E3, size==27525120; max 16):
//                         u64 t | u32 seq | u32 pid | char name[16] | u64 task, shared | u32 type, align, size, f268 ([[shared+0x88]+0x268]&1;
//                         0xFFFFFFFF sin shared o type>1, 0xFFFFFFFE puntero no valido) | u64 resultado, llamador.
//  renoirlab-0049-rsv   : n regs de 48 B (E4, las 32 primeras llamadas; max 32): u64 this, off, size | u32 fixed, orig | u64 llamador, resultado.
//  renoirlab-0049-mp    : (E7, ficha 0050) u64 llamadas E7, fallos E7 (cualquier tamano), fallos con mem[+0x40]==27525120, nregs |
//                         8 x {u64 llamador (retorno de prepare), u64 cuenta} (fallos de 27525120 B) | nregs x 152 B (max 16, los 16 primeros fallos de 27525120 B):
//                         u64 t | u32 seq | u32 pid | char name[16] | u64 this, mem([this+0x18]), llamador | u64 chain[12] (retornos).
//                         Cabecera = 32 B, tabla = 128 B, registros desde el byte 160.
//  renoirlab-0049-hm    : u64[3] = [gHwMem+0x40], [+0x48], [+0x50] (solo si gHwMem ya existe).
// ---------------------------------------------------------------------------
static bool gProbe49;
static volatile bool gAcStartGo;   // ficha 0050: rceAcStart ya salio de su espera (X5000 puede ejecutar)
enum {
	P49C_LB_CALL, P49C_LB_RET0, P49C_LB_FAIL, P49C_LB_27, P49C_LB_FAIL27, P49C_LB_REC27, P49C_LB_DROP, P49C_LB_FAIL27_E3,
	P49C_AP_CALL, P49C_AP_27, P49C_AP_FAIL27, P49C_AP_OVF,
	P49C_GT_CALL, P49C_GT_NULL, P49C_GT_27, P49C_GT_NULL27, P49C_GT_CALLER_OVF, P49C_GT_DROP,
	P49C_RS_CALL, P49C_RS_FIXED_N, P49C_RS_FIXED_SUM, P49C_RS_DROP,
	P49C_FB_ENTER, P49C_FB_TRUE, P49C_PN_CALL, P49C_PN_NULL,
	P49C_MP_CALL, P49C_MP_FAIL, P49C_MP_FAIL27, P49C_MP_CALLER_OVF, P49C_MP_DROP,   // ficha 0050 (E7), al final
	P49_N
};
#define P49_BIG 27525120ULL
#define P49INC(i) __atomic_fetch_add(&gP49c[i], 1, __ATOMIC_RELAXED)
static uint64_t gP49c[P49_N];
static uint64_t gP49St[9];
static uint64_t gP49Thr[8];          // hilos dentro de E3 (thread_t)
static uint32_t gP49LastFail27;

struct P49Lb { uint64_t t; uint32_t seq, pid; char name[16]; uint64_t size, align, limit; uint32_t orig, type;
	uint64_t d0, d8, e8; uint32_t marcas, z; uint64_t chain[12]; };
static_assert(sizeof(P49Lb) == 192, "P49Lb");
struct P49Ap { uint32_t flags, orig, type, z; uint64_t calls, fails; };
static_assert(sizeof(P49Ap) == 32, "P49Ap");
struct P49Gt { uint64_t t; uint32_t seq, pid; char name[16]; uint64_t task, shared; uint32_t type, align, size, f268; uint64_t res, caller; };
static_assert(sizeof(P49Gt) == 80, "P49Gt");
struct P49Rs { uint64_t self, off, size; uint32_t fixed, orig; uint64_t caller, res; };
static_assert(sizeof(P49Rs) == 48, "P49Rs");
struct P49Mp { uint64_t t; uint32_t seq, pid; char name[16]; uint64_t self, mem, caller; uint64_t chain[12]; };
static_assert(sizeof(P49Mp) == 152, "P49Mp");
static P49Lb gP49Lb[64];   static uint32_t gP49LbRdy[64];   static uint32_t gP49LbN;
static P49Ap gP49Ap[8];    static uint32_t gP49ApRdy[8];    static uint32_t gP49ApN;
static P49Gt gP49Gt[16];   static uint32_t gP49GtRdy[16];   static uint32_t gP49GtN;
static P49Rs gP49Rs[32];   static uint32_t gP49RsRdy[32];   static uint32_t gP49RsN;
static uint64_t gP49Caller[4], gP49CallerN[4];
static P49Mp gP49Mp[16];   static uint32_t gP49MpRdy[16];   static uint32_t gP49MpN;
static uint64_t gP49MpCaller[8], gP49MpCallerN[8];

extern "C" uint64_t gP49C1, gP49C2, gP49C3, gP49C4, gP49C5, gP49C6, gP49C7;
uint64_t gP49C1, gP49C2, gP49C3, gP49C4, gP49C5, gP49C6, gP49C7;
extern "C" uint64_t rce49LbOrig(void *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern "C" uint64_t rce49ApOrig(void *);
extern "C" uint64_t rce49GtbOrig(void *, void *, void *, uint64_t, uint64_t, uint64_t);
extern "C" uint64_t rce49RsvOrig(void *, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
extern "C" uint64_t rce49FbOrig(void *);
extern "C" uint64_t rce49PnOrig(void *, void *, uint64_t);
extern "C" uint64_t rce49MpOrig(void *);
__asm__(
	".text\n"
	".globl _rce49LbOrig\n_rce49LbOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gP49C1(%rip)\n"
	".globl _rce49ApOrig\n_rce49ApOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gP49C2(%rip)\n"
	".globl _rce49GtbOrig\n_rce49GtbOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gP49C3(%rip)\n"
	".globl _rce49RsvOrig\n_rce49RsvOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gP49C4(%rip)\n"
	".globl _rce49FbOrig\n_rce49FbOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r14\n pushq %rbx\n subq $0x10, %rsp\n movq %rdi, %rbx\n"
	"	jmpq *_gP49C5(%rip)\n"
	".globl _rce49PnOrig\n_rce49PnOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gP49C6(%rip)\n"
	// E7 IOAccelMemoryMap::prepare 0x52754: 55 | 48 89 e5 | 53 | 50 | 48 89 fb | 48 8d 77 0c (13 B, sin %rip); sigue en 0x52761
	".globl _rce49MpOrig\n_rce49MpOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %rbx\n pushq %rax\n movq %rdi, %rbx\n leaq 0xc(%rdi), %rsi\n"
	"	jmpq *_gP49C7(%rip)\n");

// Cadena de marcos de rbp (hasta n retornos), solo dentro de la pila del propio hilo (regla 6 de la ficha 0049).
// always_inline: __builtin_frame_address(0) es el marco del wrapper que la usa.
static inline __attribute__((always_inline)) void p49Chain(uint64_t *out, unsigned n)
{
	volatile uint64_t loc = 0;
	uint64_t sp = (uint64_t)(uintptr_t)&loc;
	uint64_t top = ((sp - 0x1000ULL) & ~0x3FFFULL) + 0x5000ULL;
	uint64_t fp = (uint64_t)(uintptr_t)__builtin_frame_address(0);
	for (unsigned i = 0; i < n; i++) {
		if ((fp & 7) || sp > fp || fp + 16 > top) break;
		out[i] = *(volatile const uint64_t *)(uintptr_t)(fp + 8);
		uint64_t nfp = *(volatile const uint64_t *)(uintptr_t)fp;
		if (nfp <= fp) break;
		fp = nfp;
	}
}

// E1: AMDHWMemory::allocateLargeBlocks(this, elem, size, align, limit, orig, type[pila], bool[pila]) -> bool
extern "C" __attribute__((noinline)) uint64_t rce49Lb(void *self, uint64_t elem, uint64_t size, uint64_t align,
                                                    uint64_t limit, uint64_t orig, uint64_t type, uint64_t flag)
{
	const uint8_t *o = (const uint8_t *)self;
	uint64_t d0 = *(volatile const uint64_t *)(o + 0xd0), d8 = *(volatile const uint64_t *)(o + 0xd8),
	         e8 = *(volatile const uint64_t *)(o + 0xe8);
	uint64_t r = rce49LbOrig(self, elem, size, align, limit, orig, type, flag);
	uint64_t d0b = *(volatile const uint64_t *)(o + 0xd0);
	bool fail = d0b > d0;
	P49INC(P49C_LB_CALL);
	if ((uint8_t)r == 0) P49INC(P49C_LB_RET0);
	if (fail) P49INC(P49C_LB_FAIL);
	if (size != P49_BIG) return r;
	P49INC(P49C_LB_27);
	if (!fail) {
		if (__atomic_exchange_n(&gP49LastFail27, 0, __ATOMIC_RELAXED)) P49INC(P49C_LB_REC27);
		return r;
	}
	P49INC(P49C_LB_FAIL27);
	__atomic_store_n(&gP49LastFail27, 1, __ATOMIC_RELAXED);
	uint32_t idx = __atomic_fetch_add(&gP49LbN, 1, __ATOMIC_RELAXED);
	if (idx >= 64) { P49INC(P49C_LB_DROP); return r; }
	P49Lb *g = &gP49Lb[idx];
	g->t = mach_absolute_time();
	g->seq = idx + 1;
	g->pid = (uint32_t)proc_selfpid();
	proc_selfname(g->name, 16);
	g->size = size; g->align = align; g->limit = limit;
	g->orig = (uint32_t)orig; g->type = (uint32_t)type;
	g->d0 = d0; g->d8 = d8; g->e8 = e8;
	uint32_t m = 0;
	uintptr_t th = (uintptr_t)current_thread();
	for (unsigned i = 0; i < 8; i++) if (__atomic_load_n(&gP49Thr[i], __ATOMIC_RELAXED) == th) { m |= 1; break; }
	if (m & 1) P49INC(P49C_LB_FAIL27_E3);
	if (d0 != 0 && e8 <= size && d8 <= size) m |= 2;
	g->marcas = m; g->z = 0;
	p49Chain(g->chain, 12);   // ficha 0050: 12 marcos (antes 6)
	__atomic_store_n(&gP49LbRdy[idx], 1, __ATOMIC_RELEASE);
	return r;
}

// E2: AMDAccelVidMemory::allocPhysical(this) -> bool
extern "C" __attribute__((noinline)) uint64_t rce49Ap(void *self)
{
	const uint8_t *o = (const uint8_t *)self;
	bool big = *(volatile const uint64_t *)(o + 0x40) == P49_BIG;
	uint32_t f = 0, org = 0, ty = 0;
	if (big) {
		f = *(volatile const uint32_t *)(o + 0x128); org = *(volatile const uint32_t *)(o + 0x12c);
		ty = *(volatile const uint32_t *)(o + 0x130);
	}
	uint64_t r = rce49ApOrig(self);
	P49INC(P49C_AP_CALL);
	if (!big) return r;
	P49INC(P49C_AP_27);
	bool fail = (uint8_t)r == 0;
	if (fail) P49INC(P49C_AP_FAIL27);
	P49Ap *e = nullptr;
	uint32_t n = __atomic_load_n(&gP49ApN, __ATOMIC_ACQUIRE);
	if (n > 8) n = 8;
	for (uint32_t i = 0; i < n; i++) {
		if (__atomic_load_n(&gP49ApRdy[i], __ATOMIC_ACQUIRE) && gP49Ap[i].flags == f && gP49Ap[i].orig == org && gP49Ap[i].type == ty) { e = &gP49Ap[i]; break; }
	}
	if (!e) {
		uint32_t idx = __atomic_fetch_add(&gP49ApN, 1, __ATOMIC_RELAXED);
		if (idx >= 8) { P49INC(P49C_AP_OVF); return r; }
		e = &gP49Ap[idx];
		e->flags = f; e->orig = org; e->type = ty; e->z = 0;
		__atomic_store_n(&gP49ApRdy[idx], 1, __ATOMIC_RELEASE);
	}
	__atomic_fetch_add(&e->calls, 1, __ATOMIC_RELAXED);
	if (fail) __atomic_fetch_add(&e->fails, 1, __ATOMIC_RELAXED);
	return r;
}

// E3: AMDGraphicsAccelerator::allocateGlobalTempBuffer(this, task, shared, type, align, size) -> puntero
extern "C" __attribute__((noinline)) uint64_t rce49Gtb(void *self, void *task, void *shared, uint64_t type, uint64_t align, uint64_t size)
{
	uint64_t caller = (uint64_t)(uintptr_t)__builtin_return_address(0);
	bool big = (uint32_t)size == (uint32_t)P49_BIG;
	uint32_t f268 = 0xFFFFFFFFu;
	if (big && shared && (uint32_t)type <= 1) {
		uint64_t p = *(volatile const uint64_t *)((const uint8_t *)shared + 0x88);
		f268 = (p >= 0xFFFFFF8000000000ULL) ? (uint32_t)(*(volatile const uint8_t *)(uintptr_t)(p + 0x268) & 1) : 0xFFFFFFFEu;
	}
	int slot = -1;
	uintptr_t th = (uintptr_t)current_thread();
	for (unsigned i = 0; i < 8; i++) {
		uint64_t z = 0;
		if (__atomic_compare_exchange_n(&gP49Thr[i], &z, (uint64_t)th, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) { slot = (int)i; break; }
	}
	uint64_t r = rce49GtbOrig(self, task, shared, type, align, size);
	if (slot >= 0) __atomic_store_n(&gP49Thr[slot], 0, __ATOMIC_RELEASE);
	P49INC(P49C_GT_CALL);
	if (r == 0) P49INC(P49C_GT_NULL);
	if (!big) return r;
	P49INC(P49C_GT_27);
	if (r == 0) P49INC(P49C_GT_NULL27);
	bool seen = false;
	for (unsigned i = 0; i < 4; i++) {
		uint64_t c = __atomic_load_n(&gP49Caller[i], __ATOMIC_RELAXED);
		if (c == 0) {
			uint64_t z = 0;
			__atomic_compare_exchange_n(&gP49Caller[i], &z, caller, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
			c = __atomic_load_n(&gP49Caller[i], __ATOMIC_RELAXED);
		}
		if (c == caller) { __atomic_fetch_add(&gP49CallerN[i], 1, __ATOMIC_RELAXED); seen = true; break; }
	}
	if (!seen) P49INC(P49C_GT_CALLER_OVF);
	uint32_t idx = __atomic_fetch_add(&gP49GtN, 1, __ATOMIC_RELAXED);
	if (idx >= 16) { P49INC(P49C_GT_DROP); return r; }
	P49Gt *g = &gP49Gt[idx];
	g->t = mach_absolute_time();
	g->seq = idx + 1;
	g->pid = (uint32_t)proc_selfpid();
	proc_selfname(g->name, 16);
	g->task = (uint64_t)(uintptr_t)task; g->shared = (uint64_t)(uintptr_t)shared;
	g->type = (uint32_t)type; g->align = (uint32_t)align; g->size = (uint32_t)size; g->f268 = f268;
	g->res = r; g->caller = caller;
	__atomic_store_n(&gP49GtRdy[idx], 1, __ATOMIC_RELEASE);
	return r;
}

// E4: AMDHWMemory::reserve(this, elem, off, size, fixed, orig) -> bool
extern "C" __attribute__((noinline)) uint64_t rce49Rsv(void *self, uint64_t elem, uint64_t off, uint64_t size, uint64_t fixed, uint64_t orig)
{
	uint64_t caller = (uint64_t)(uintptr_t)__builtin_return_address(0);
	uint64_t r = rce49RsvOrig(self, elem, off, size, fixed, orig);
	P49INC(P49C_RS_CALL);
	if ((uint8_t)fixed) { P49INC(P49C_RS_FIXED_N); __atomic_fetch_add(&gP49c[P49C_RS_FIXED_SUM], size, __ATOMIC_RELAXED); }
	uint32_t idx = __atomic_fetch_add(&gP49RsN, 1, __ATOMIC_RELAXED);
	if (idx >= 32) { P49INC(P49C_RS_DROP); return r; }
	P49Rs *g = &gP49Rs[idx];
	g->self = (uint64_t)(uintptr_t)self; g->off = off; g->size = size;
	g->fixed = (uint8_t)fixed; g->orig = (uint32_t)orig; g->caller = caller; g->res = r;
	__atomic_store_n(&gP49RsRdy[idx], 1, __ATOMIC_RELEASE);
	return r;
}

// E5: IOAccelResource2::fallback() -> bool
extern "C" __attribute__((noinline)) uint64_t rce49Fb(void *self)
{
	P49INC(P49C_FB_ENTER);
	uint64_t r = rce49FbOrig(self);
	if ((uint8_t)r) P49INC(P49C_FB_TRUE);
	return r;
}

// E6: IOAccelResource2::prepareInTaskWithOption(task, opt) -> puntero
extern "C" __attribute__((noinline)) uint64_t rce49Pn(void *self, void *task, uint64_t opt)
{
	uint64_t r = rce49PnOrig(self, task, opt);
	P49INC(P49C_PN_CALL);
	if (r == 0) P49INC(P49C_PN_NULL);
	return r;
}

// E7: IOAccelMemoryMap::prepare(this) -> bool en al (ficha 0050)
extern "C" __attribute__((noinline)) uint64_t rce49Mp(void *self)
{
	uint64_t caller = (uint64_t)(uintptr_t)__builtin_return_address(0);
	uint64_t r = rce49MpOrig(self);
	P49INC(P49C_MP_CALL);
	if ((uint8_t)r) return r;
	P49INC(P49C_MP_FAIL);
	uint64_t mem = *(volatile const uint64_t *)((const uint8_t *)self + 0x18);
	if (mem < 0xFFFFFF8000000000ULL) return r;
	if (*(volatile const uint64_t *)(uintptr_t)(mem + 0x40) != P49_BIG) return r;
	P49INC(P49C_MP_FAIL27);
	bool seen = false;
	for (unsigned i = 0; i < 8; i++) {
		uint64_t c = __atomic_load_n(&gP49MpCaller[i], __ATOMIC_RELAXED);
		if (c == 0) {
			uint64_t z = 0;
			__atomic_compare_exchange_n(&gP49MpCaller[i], &z, caller, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
			c = __atomic_load_n(&gP49MpCaller[i], __ATOMIC_RELAXED);
		}
		if (c == caller) { __atomic_fetch_add(&gP49MpCallerN[i], 1, __ATOMIC_RELAXED); seen = true; break; }
	}
	if (!seen) P49INC(P49C_MP_CALLER_OVF);
	uint32_t idx = __atomic_fetch_add(&gP49MpN, 1, __ATOMIC_RELAXED);
	if (idx >= 16) { P49INC(P49C_MP_DROP); return r; }
	P49Mp *g = &gP49Mp[idx];
	g->t = mach_absolute_time();
	g->seq = idx + 1;
	g->pid = (uint32_t)proc_selfpid();
	proc_selfname(g->name, 16);
	g->self = (uint64_t)(uintptr_t)self; g->mem = mem; g->caller = caller;
	p49Chain(g->chain, 12);
	__atomic_store_n(&gP49MpRdy[idx], 1, __ATOMIC_RELEASE);
	return r;
}

static bool p49Match(uint64_t a, const uint8_t *e)
{
	const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)a;
	for (unsigned i = 0; i < 20; i++) if (t[i] != e[i]) return false;
	return true;
}
static void p49Hook(unsigned idx, uint64_t addr, const uint8_t *stock, unsigned len, uint64_t *cont, void *wrapper, const char *nm, const uint8_t *id20)
{
	char d[64], m[120];
	if (!addr) { gP49St[idx] = 2; snprintf(m, sizeof(m), "p49:%s:sin-base", nm); accMark(m); return; }
	if (!p49Match(addr, id20)) { gP49St[idx] = 2; snprintf(m, sizeof(m), "p49:%s:id20-distinto", nm); accMark(m); return; }
	*cont = addr + len;
	bool ok = rcePatchJump(addr, stock, len, wrapper, d, sizeof(d));
	gP49St[idx] = ok ? 1 : 2;
	snprintf(m, sizeof(m), "p49:%s:%s %s", nm, ok ? "ok" : "FAIL", d);
	accMark(m);
}
static void patch49Install(uint64_t collectionBase)
{
	static const uint8_t p12[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54 };
	static const uint8_t i1[20] = { 0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,0x50,0x45,0x89,0xce,0x4c,0x89,0x45 };
	static const uint8_t i2x[20] = { 0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,0x48,0x83,0xec,0x18,0x48,0x83,0xbf };
	static const uint8_t i3[20] = { 0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,0x48,0x83,0xec,0x28,0x83,0xf9,0x01 };
	static const uint8_t i4[20] = { 0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,0x48,0x83,0xec,0x18,0x48,0x89,0x4d };
	const uint64_t x = collectionBase + kX5000Vmaddr;
	gP49St[6] = x;
	p49Hook(0, x + 0x53d94ULL, p12, 12, &gP49C1, (void *)(uintptr_t)&rce49Lb, "E1", i1);
	p49Hook(1, x + 0x39cc6ULL, p12, 12, &gP49C2, (void *)(uintptr_t)&rce49Ap, "E2", i2x);
	p49Hook(2, x + 0x5750ULL, p12, 12, &gP49C3, (void *)(uintptr_t)&rce49Gtb, "E3", i3);
	p49Hook(3, x + 0x5401aULL, p12, 12, &gP49C4, (void *)(uintptr_t)&rce49Rsv, "E4", i4);
}
// E5-E7 (IOAcceleratorFamily2). Causa del 0 medido: patch49Install corre al aparecer la coleccion (HWServices), cuando el resumen
// de kexts aun no tiene IOAcceleratorFamily2 (glInitSearchFix lo encuentra mas tarde con la misma funcion). Se llama justo antes de
// gAccPatchesDone: rceAcStart espera ese flag, asi que nadie ejecuta estas funciones mientras se escriben los bytes.
static void patch49InstallAcc(void)
{
	static const uint8_t p12[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54 };
	static const uint8_t p14[14] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x56, 0x53, 0x48, 0x83, 0xEC, 0x10, 0x48, 0x89, 0xFB };
	static const uint8_t p13[13] = { 0x55, 0x48, 0x89, 0xE5, 0x53, 0x50, 0x48, 0x89, 0xFB, 0x48, 0x8D, 0x77, 0x0C };
	static const uint8_t i5[20] = { 0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x10,0x48,0x89,0xfb,0x48,0x8b,0x07,0xff,0x90,0x30 };
	static const uint8_t i6[20] = { 0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,0x50,0x41,0x89,0xd6,0x49,0x89,0xf7 };
	static const uint8_t i7[20] = { 0x55,0x48,0x89,0xe5,0x53,0x50,0x48,0x89,0xfb,0x48,0x8d,0x77,0x0c,0x8b,0x47,0x0c,0x85,0xc0,0x75,0x06 };
	char d[96], m[64];
	uint64_t i2 = 0;
	unsigned waited = 0;
	for (;;) {
		i2 = findKextBaseAny("IOAcceleratorFamily2", d, sizeof(d), nullptr);
		if (i2 || waited >= 8000 || gAcStartGo) break;
		IOSleep(20); waited += 20;
	}
	snprintf(m, sizeof(m), "p49:i2base:%s wait=%u", i2 ? "ok" : "none", waited);
	accMark(m);
	gP49St[7] = i2;
	if (i2 && gAcStartGo) { accMark("p49:acc-ya-arranco"); i2 = 0; }   // A1: no escribir en caliente
	p49Hook(4, i2 ? i2 + 0x277baULL : 0, p14, 14, &gP49C5, (void *)(uintptr_t)&rce49Fb, "E5", i5);
	if (i2 && gAcStartGo) { accMark("p49:acc-ya-arranco"); i2 = 0; }
	p49Hook(5, i2 ? i2 + 0x27486ULL : 0, p12, 12, &gP49C6, (void *)(uintptr_t)&rce49Pn, "E6", i6);
	if (i2 && gAcStartGo) { accMark("p49:acc-ya-arranco"); i2 = 0; }
	p49Hook(8, i2 ? i2 + 0x52754ULL : 0, p13, 13, &gP49C7, (void *)(uintptr_t)&rce49Mp, "E7", i7);
}

static void p49Set(const char *k, const void *p, size_t n)
{
	OSData *d = OSData::withBytes(p, (unsigned)n);
	if (d) { gIgpuNode->setProperty(k, d); d->release(); }
}
static void p49Thread(void *, wait_result_t)
{
	uint64_t prev[P49_N + 24];
	bool first = true;
	for (;;) {
		IOSleep(2000);
		if (!gIgpuNode) continue;
		uint64_t cur[P49_N + 24] = {};
		for (unsigned i = 0; i < P49_N; i++) cur[i] = __atomic_load_n(&gP49c[i], __ATOMIC_RELAXED);
		unsigned nLb = 0, nAp = 0, nGt = 0, nRs = 0, nMp = 0;
		while (nLb < 64 && __atomic_load_n(&gP49LbRdy[nLb], __ATOMIC_ACQUIRE)) nLb++;
		while (nAp < 8 && __atomic_load_n(&gP49ApRdy[nAp], __ATOMIC_ACQUIRE)) nAp++;
		while (nGt < 16 && __atomic_load_n(&gP49GtRdy[nGt], __ATOMIC_ACQUIRE)) nGt++;
		while (nRs < 32 && __atomic_load_n(&gP49RsRdy[nRs], __ATOMIC_ACQUIRE)) nRs++;
		while (nMp < 16 && __atomic_load_n(&gP49MpRdy[nMp], __ATOMIC_ACQUIRE)) nMp++;
		const uint8_t *hm = (const uint8_t *)gHwMem;
		cur[P49_N + 0] = nLb; cur[P49_N + 1] = nAp; cur[P49_N + 2] = nGt; cur[P49_N + 3] = nRs;
		cur[P49_N + 4] = hm ? *(volatile const uint64_t *)(hm + 0x40) : 0;
		cur[P49_N + 5] = hm ? *(volatile const uint64_t *)(hm + 0x48) : 0;
		cur[P49_N + 6] = hm ? *(volatile const uint64_t *)(hm + 0x50) : 0;
		uint64_t cs = 0;
		for (unsigned i = 0; i < 4; i++) cs += __atomic_load_n(&gP49CallerN[i], __ATOMIC_RELAXED);
		cur[P49_N + 7] = cs;
		for (unsigned i = 0; i < 9; i++) cur[P49_N + 8 + i] = __atomic_load_n(&gP49St[i], __ATOMIC_RELAXED);
		cur[P49_N + 17] = nMp;
		uint64_t cm = 0;
		for (unsigned i = 0; i < 8; i++) cm += __atomic_load_n(&gP49MpCallerN[i], __ATOMIC_RELAXED);
		cur[P49_N + 18] = cm;
		if (!first && memcmp(cur, prev, sizeof(cur)) == 0) continue;
		first = false;
		memcpy(prev, cur, sizeof(cur));
		p49Set("renoirlab-0049-state", gP49St, sizeof(gP49St));
		p49Set("renoirlab-0049-cnt", cur, P49_N * sizeof(uint64_t));
		if (nLb) p49Set("renoirlab-0049-lb", gP49Lb, nLb * sizeof(P49Lb));
		if (nAp) {
			static P49Ap ap[8];
			for (unsigned i = 0; i < nAp; i++) {
				ap[i] = gP49Ap[i];
				ap[i].calls = __atomic_load_n(&gP49Ap[i].calls, __ATOMIC_RELAXED);
				ap[i].fails = __atomic_load_n(&gP49Ap[i].fails, __ATOMIC_RELAXED);
			}
			p49Set("renoirlab-0049-ap", ap, nAp * sizeof(P49Ap));
		}
		{
			static uint8_t gb[4 * 8 + 4 * 16 + 16 * sizeof(P49Gt)];
			uint64_t *h = (uint64_t *)gb;
			h[0] = cur[P49C_GT_CALL]; h[1] = cur[P49C_GT_27]; h[2] = cur[P49C_GT_NULL27]; h[3] = nGt;
			for (unsigned i = 0; i < 4; i++) {
				h[4 + 2 * i] = __atomic_load_n(&gP49Caller[i], __ATOMIC_RELAXED);
				h[5 + 2 * i] = __atomic_load_n(&gP49CallerN[i], __ATOMIC_RELAXED);
			}
			memcpy(gb + 96, gP49Gt, nGt * sizeof(P49Gt));
			p49Set("renoirlab-0049-gtb", gb, 96 + nGt * sizeof(P49Gt));
		}
		{
			static uint8_t mb[32 + 8 * 16 + 16 * sizeof(P49Mp)];
			uint64_t *h = (uint64_t *)mb;
			h[0] = cur[P49C_MP_CALL]; h[1] = cur[P49C_MP_FAIL]; h[2] = cur[P49C_MP_FAIL27]; h[3] = nMp;
			for (unsigned i = 0; i < 8; i++) {
				h[4 + 2 * i] = __atomic_load_n(&gP49MpCaller[i], __ATOMIC_RELAXED);
				h[5 + 2 * i] = __atomic_load_n(&gP49MpCallerN[i], __ATOMIC_RELAXED);
			}
			memcpy(mb + 160, gP49Mp, nMp * sizeof(P49Mp));
			p49Set("renoirlab-0049-mp", mb, 160 + nMp * sizeof(P49Mp));
		}
		if (nRs) p49Set("renoirlab-0049-rsv", gP49Rs, nRs * sizeof(P49Rs));
		if (hm) p49Set("renoirlab-0049-hm", &cur[P49_N + 4], 3 * sizeof(uint64_t));
	}
}
static void startProbe49(void)
{
	thread_t th = nullptr;
	if (kernel_thread_start(&p49Thread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
}

// ---------------------------------------------------------------------------
// VRAM physical base for GPU VM page tables (2026-12-09 09:40).
// Boot 09:21 dump: VM_CONTEXT0 PT base 0xafdfc001 (system-physical: FB_OFFSET 0xa0000000 + offset, set by
// HWLibs) but CONTEXT1/2 PT base 0x1b6f3000/0x1b6fe000 = plain VRAM offsets (dGPU convention, VRAM at
// physical 0). SDMA then faulted in VMID1 (SDMA_PAGE_FAULT/PAGE_NULL, MMHUB fault VMID1 read 0x400200000).
// On the APU the hub needs system-physical addresses for local (SYSTEM=0) PDEs/PTEs and PT bases
// (amdgpu does the same: vram_base_offset = MC_VM_FB_OFFSET<<24 added to VRAM addresses).
// X5000 paths (KDK offsets, verified by disassembly):
//  - AMDGFX9VMM::prepareVMInvalidateRequest 0x6eaae: PT_BASE value = info+0x18 verbatim (if info+0x24 bit0);
//    request layout {reg lo, val lo, reg hi, val hi,...} -> fix val lo/hi after the call.
//  - AMDHWVMContext::mapVMPT calls getPTEValue/getPDEValue with addr 0 (flags only) and passes the real
//    address to updateContiguousPTEsWithDMAUsingAddr 0x56868 (rcx=addr, r8=flags, r9=incr) -> SDMA PTE gen.
//    Fix addr there when flags valid (bit0), local (bit1 SYSTEM clear) and not PDE-as-PTE (bit54).
//    When patchGlProbe already holds 0x56868/0x6EF30 this suite does not install rceVfUpd: the DMA
//    adjustment goes through the glprobe hook rceGlDmaUpd (gVfDma, ficha 0003) and the getPTEValue
//    adjustment is folded into rceGlPte (gVfFold).
//  - getPDEValue 0x6eee2 / getPTEValue 0x6ef30 / decodePTE 0x6efa8: pure functions, reimplemented 1:1 from
//    the disassembly; the address is adjusted only when nonzero (addr 0 = flags-only call above), decodePTE
//    does the inverse so X5000 keeps seeing VRAM offsets when it walks its own tables.
// Base/size read from hardware (MMHUB FB_OFFSET 0x1A817, FB_LOCATION 0x1A82c/d) by agpFixThread.
// Off with -rceNoVramFix.
static bool gNoVramFix;
static volatile uint64_t gVramPhys, gVramSize;
static volatile uint32_t gVfUpd, gVfPte, gVfPde, gVfDec, gVfInv, gVfEarly;
static volatile uint32_t gVfInvProbe;  // ficha 0011: llamadas a prepareVMInvalidateRequest con info+0x24&1
static volatile uint32_t gVfFold;      // v68: el ajuste de getPTEValue se pliega en rceGlPte (0x6EF30 ocupado)
static volatile uint32_t gVfDmaMark;   // v68: vf:dma se registra una sola vez
static volatile uint32_t gVfDma;       // ficha 0003: rceGlDmaUpd ajusta la direccion del PTE (+gVramPhys)
static inline bool vfLocal(uint64_t a) { return gVramPhys && a && a < gVramSize; }
extern "C" uint64_t gVfUpdCont, gVfInvCont;
uint64_t gVfUpdCont, gVfInvCont;
extern "C" uint64_t rceVfUpdOrig(void *t, uint64_t dst, uint64_t cnt, uint64_t addr, uint64_t flags, uint64_t incr);
extern "C" uint64_t rceVfInvOrig(void *t, void *req, void *info, uint64_t b);
static void ctxProbeNoteVfInv(uint32_t hub, uint32_t vmid);   // ficha 0015: correlacion por hilo
__asm__(
	".text\n"
	".globl _rceVfUpdOrig\n_rceVfUpdOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gVfUpdCont(%rip)\n"
	".globl _rceVfInvOrig\n_rceVfInvOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gVfInvCont(%rip)\n");
extern "C" uint64_t rceVfUpd(void *t, uint64_t dst, uint64_t cnt, uint64_t addr, uint64_t flags, uint64_t incr)
{
	if ((flags & 1) && !(flags & 2) && addr) {
		if (!gVramPhys) gVfEarly++;
		else if (addr < gVramSize) { addr += gVramPhys; gVfUpd++; }
	}
	return rceVfUpdOrig(t, dst, cnt, addr, flags, incr);
}
extern "C" uint64_t rceVfInv(void *t, void *req, void *info, uint64_t b)
{
	uint64_t r = rceVfInvOrig(t, req, info, b);
	if (*((volatile uint8_t *)info + 0x24) & 1) {
		volatile uint32_t *q = (volatile uint32_t *)req;
		uint64_t pd = (uint64_t)q[1] | ((uint64_t)q[3] << 32);
		if (!gVramPhys) { if (pd) gVfEarly++; }
		else if (pd && (pd & ~0xfffULL) < gVramSize) {
			uint64_t old = pd;
			pd += gVramPhys;
			q[1] = (uint32_t)pd; q[3] = (uint32_t)(pd >> 32);
			uint32_t n = gVfInv + 1;
			gVfInv = n;
			if (n == 1) {
				char m[72];
				snprintf(m, sizeof(m), "vf:inv %llx -> %llx", (unsigned long long)old, (unsigned long long)pd);
				accMark(m);
			}
		}
		// ficha 0011: sonda de contexto VM; solo lee info/req y registra, sin cambiar el flujo.
		uint32_t pn = gVfInvProbe + 1;
		gVfInvProbe = pn;
		uint32_t hub = *(const volatile uint32_t *)info;
		uint32_t vmid = *(const volatile uint32_t *)((const volatile uint8_t *)info + 4);
		ctxProbeNoteVfInv(hub, vmid);   // ficha 0015: si hay un assignVMID activo en este hilo, marca hub/vmid
		if (pn <= 8 || vmid == 12) {
			uint64_t ptraw = *(const volatile uint64_t *)((const volatile uint8_t *)info + 0x18);
			uint64_t ptadj = (uint64_t)q[1] | ((uint64_t)q[3] << 32);
			char m[96];
			snprintf(m, sizeof(m), "vf:inv hub=%u vmid=%u ptraw=%llx ptadj=%llx",
			         (unsigned)hub, (unsigned)vmid, (unsigned long long)ptraw, (unsigned long long)ptadj);
			accMark(m);
		}
	}
	return r;
}
// getPDEValue(this, level, addr): 1:1 with 0x6eee2..0x6ef2e
extern "C" uint64_t rceVfPde(void *t, uint32_t level, uint64_t addr)
{
	const uint8_t *th = (const uint8_t *)t;
	uint32_t l = level + 1, n = *(const uint32_t *)(th + 0xb34);
	uint64_t hi = 0;
	if (l == n) hi = (uint64_t)(uint32_t)(*(const uint32_t *)(th + 0xab8 + (uint64_t)l * 32) + 0x14) << 59;
	if (vfLocal(addr)) { addr += gVramPhys; gVfPde++; }
	uint64_t v = (addr & 0xffffffffffc0ULL) | ((uint64_t)(l > n) << 56);
	return hi + v + 1;
}
// getPTEValue(this, level, addr, flags, frag): 1:1 with 0x6ef30..0x6efa7
extern "C" uint64_t rceVfPte(void *t, uint32_t level, uint64_t addr, uint32_t f, uint32_t frag)
{
	uint32_t n = *(const uint32_t *)((const uint8_t *)t + 0xb34);
	uint32_t r10 = ((f >> 3) & 4) | ((f >> 2) & 2);
	uint32_t e = (r10 + (f & 4) * 4) | ((f << 5) & 0x60);
	if (!(f & 8) && vfLocal(addr)) { addr += gVramPhys; gVfPte++; }   // PTE bit1 SYSTEM = flags bit3
	uint64_t low = (uint64_t)(uint32_t)(((frag & 0x1f) << 7) + e + 1);
	uint64_t mt = (f & 0x10) ? 0 : 0x600000000000000ULL;
	return mt | (addr & 0xfffffffff000ULL) | low | ((uint64_t)(level < n) << 54);
}
// decodePTE(this, pte, *addr, *isSystem): 1:1 with 0x6efa8..0x6efd2, plus the inverse adjustment
extern "C" uint8_t rceVfDec(void *, uint64_t pte, uint64_t *addr, uint8_t *sys)
{
	if (pte & 1) {
		uint8_t s1 = (uint8_t)((pte >> 1) & 1);
		uint64_t a = pte & 0xfffffffff000ULL;
		if (!s1 && gVramPhys && a >= gVramPhys && a < gVramPhys + gVramSize) { a -= gVramPhys; gVfDec++; }
		*sys = s1;
		*addr = a;
	}
	return (uint8_t)(pte & 1);
}
// Declarado antes de patchVramFix: la rama nueva compara el destino del salto de 0x6EF30 con este hook.
extern "C" uint64_t rceGlPte(void *self, uint32_t level, uint64_t addr, uint32_t flags, uint32_t idx);
static bool patchVramFix(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoVramFix) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t s12[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54 };
	static const uint8_t pde[12] = { 0x55, 0x48, 0x89, 0xE5, 0xFF, 0xC6, 0x8B, 0x87, 0x34, 0x0B, 0x00, 0x00 };
	static const uint8_t pte[12] = { 0x55, 0x48, 0x89, 0xE5, 0x89, 0xC8, 0xC1, 0xE8, 0x02, 0x83, 0xE0, 0x02 };
	static const uint8_t dec[12] = { 0x55, 0x48, 0x89, 0xE5, 0x48, 0x89, 0xF0, 0xA8, 0x01, 0x74, 0x1C, 0x89 };
	const volatile uint8_t *td = (const volatile uint8_t *)(uintptr_t)(x + 0x56868ULL);
	const volatile uint8_t *tp = (const volatile uint8_t *)(uintptr_t)(x + 0x6EF30ULL);
	const bool jmpDma = td[0] == 0x48 && td[1] == 0xB8 && td[10] == 0xFF && td[11] == 0xE0;
	const bool jmpPte = tp[0] == 0x48 && tp[1] == 0xB8 && tp[10] == 0xFF && tp[11] == 0xE0;
	// v68 (ficha 0002): patchGlProbe corre antes y engancha 0x56868 y/o 0x6EF30 con su salto absoluto de
	// 12 bytes (48 B8 <imm64> FF E0). En ese caso se instalan los 3 sitios que no choca (0x6eaae, 0x6eee2,
	// 0x6efa8); 0x6EF30 se pliega en rceGlPte (gVfFold) si su salto apunta a ese hook, o recibe rceVfPte si
	// sigue stock; 0x56868 no se toca porque ya es el hook de glprobe (rceGlDmaUpd), que ajusta la direccion
	// del PTE con gVfDma (ficha 0003). Si 0x6EF30 tiene un salto a otro destino: FAIL sin instalar nada.
	if (jmpDma || jmpPte) {
		const struct { uint64_t off; const uint8_t *st; void *fn; } v[3] = {
			{ 0x6eaae, s12, (void *)(uintptr_t)&rceVfInv },
			{ 0x6eee2, pde, (void *)(uintptr_t)&rceVfPde },
			{ 0x6efa8, dec, (void *)(uintptr_t)&rceVfDec },
		};
		for (unsigned i = 0; i < 3; i++) {
			const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)(x + v[i].off);
			for (unsigned k = 0; k < 12; k++)
				if (t[k] != v[i].st[k]) { snprintf(dbg, dbgLen, "stock %llx", (unsigned long long)v[i].off); return false; }
		}
		bool fold = false;
		if (jmpPte) {
			uint64_t dst = 0;
			for (unsigned i = 0; i < 8; i++) dst |= (uint64_t)tp[2 + i] << (8 * i);
			if (dst != (uint64_t)(uintptr_t)&rceGlPte) { snprintf(dbg, dbgLen, "6ef30 destino %llx", (unsigned long long)dst); return false; }
			fold = true;
		} else {
			for (unsigned k = 0; k < 12; k++)
				if (tp[k] != pte[k]) { snprintf(dbg, dbgLen, "stock 6ef30"); return false; }
		}
		gVfInvCont = x + 0x6eaaeULL + 12;   // antes de instalar rceVfInv: sin esto el primer request salta a 0
		char d[64];
		for (unsigned i = 0; i < 3; i++)
			if (!rcePatchJump(x + v[i].off, v[i].st, 12, v[i].fn, d, sizeof(d))) {
				snprintf(dbg, dbgLen, "jmp %llx %s", (unsigned long long)v[i].off, d);
				return false;
			}
		if (fold) {
			gVfFold = 1;
		} else {
			if (!rcePatchJump(x + 0x6EF30ULL, pte, 12, (void *)(uintptr_t)&rceVfPte, d, sizeof(d))) {
				snprintf(dbg, dbgLen, "jmp 6ef30 %s", d);
				return false;
			}
		}
		// ficha 0003: el ajuste de direcciones del camino DMA (0x56868) lo hace rceGlDmaUpd, que ya
		// instalo patchGlProbe; el flag solo se prende si ese sitio tiene el salto (jmpDma). Si quedo
		// stock no hay hook que ajuste y gVfDma queda apagado (el log lo anota como dma=stock).
		gVfDma = jmpDma ? 1 : 0;
		if (fold)
			snprintf(dbg, dbgLen, jmpDma ? "3+1(pte=glprobe, dma=fold)" : "3+1(pte=glprobe, dma=stock)");
		else
			snprintf(dbg, dbgLen, jmpDma ? "4+0(dma=glprobe)" : "4+0(dma=stock)");
		return true;
	}
	// verify every site before touching any of them
	const struct { uint64_t off; const uint8_t *st; void *fn; } h[5] = {
		{ 0x56868, s12, (void *)(uintptr_t)&rceVfUpd }, { 0x6eaae, s12, (void *)(uintptr_t)&rceVfInv },
		{ 0x6eee2, pde, (void *)(uintptr_t)&rceVfPde }, { 0x6ef30, pte, (void *)(uintptr_t)&rceVfPte },
		{ 0x6efa8, dec, (void *)(uintptr_t)&rceVfDec },
	};
	for (unsigned i = 0; i < 5; i++) {
		const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)(x + h[i].off);
		for (unsigned k = 0; k < 12; k++)
			if (t[k] != h[i].st[k]) { snprintf(dbg, dbgLen, "stock %llx", (unsigned long long)h[i].off); return false; }
	}
	gVfUpdCont = x + 0x56868ULL + 12;
	gVfInvCont = x + 0x6eaaeULL + 12;
	char d[64];
	for (unsigned i = 0; i < 5; i++)
		if (!rcePatchJump(x + h[i].off, h[i].st, 12, h[i].fn, d, sizeof(d))) { snprintf(dbg, dbgLen, "jmp%u %s", i, d); return false; }
	snprintf(dbg, dbgLen, "5/5");
	return true;
}

// ---------------------------------------------------------------------------
// Ficha 0014: base del paquete MAP_PROCESS (fillMapProcessPacket 0x82aee-0x82bb0).
// El original arma packet+4 (VMID/PASID), llama a adjustVRAMAddress con el VMPD y
// guarda la base resultante (offset de VRAM) en packet+8/+0xc. Tras llamar al
// original se suma gVramPhys con la misma condicion que rceVfInv (0x6eaae), sin
// tocar packet+4, packet+0x40 ni otros campos. No se engancha vtable+0x200
// (adjustVRAMAddress 0x5474e) porque tambien lo usa AMDHWVMM::assignVMID (0x585ae).
// El salto de 12 B en 0x82aee corta `mov %rcx,%r15` (0x82af9-0x82afb): el trampolin
// reproduce los 14 B stock completos y continua en 0x82afc (`49 89 D4`, no 0x82afa).
// Escape -rceNoMapProcFix; tambien se apaga con -rceNoVramFix.
// ---------------------------------------------------------------------------
static bool gNoMapProcFix;
static volatile uint32_t gMpCalls, gMpNoVram;
extern "C" uint64_t gMapProcCont;
uint64_t gMapProcCont;
extern "C" uint64_t rceMapProcOrig(void *hwch, void *packet, void *vmpd, uint64_t ctx,
                                   uint32_t a5, uint32_t a6, uint32_t vmid);
extern "C" uint64_t rceMapProc(void *hwch, void *packet, void *vmpd, uint64_t ctx,
                               uint32_t a5, uint32_t a6, uint32_t vmid);
__asm__(
	".text\n"
	".globl _rceMapProcOrig\n_rceMapProcOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r12\n pushq %rbx\n"
	"	movq %rcx, %r15\n"
	"	jmpq *_gMapProcCont(%rip)\n");
extern "C" uint64_t rceMapProc(void *hwch, void *packet, void *vmpd, uint64_t ctx,
                               uint32_t a5, uint32_t a6, uint32_t vmid)
{
	uint64_t r = rceMapProcOrig(hwch, packet, vmpd, ctx, a5, a6, vmid);
	volatile uint32_t *p = (volatile uint32_t *)packet;
	uint32_t n = gMpCalls + 1;
	gMpCalls = n;
	uint64_t vp = gVramPhys;   // copia local coherente: primero vp, luego vs
	uint64_t vs = gVramSize;
	if (!vp) gMpNoVram = gMpNoVram + 1;
	uint64_t base = (uint64_t)p[2] | ((uint64_t)p[3] << 32);
	uint64_t final = base;
	if (vp && base && (base & ~0xfffULL) < vs) {
		final = base + vp;
		p[2] = (uint32_t)final;
		p[3] = (uint32_t)(final >> 32);
	}
	uint32_t ctl = p[1];
	uint32_t nv = gMpNoVram;
	if (n <= 8) {
		char m[128];
		snprintf(m, sizeof(m), "mpfix n=%u ctl=%x base=%llx final=%llx nv=%u",
		         (unsigned)n, (unsigned)ctl, (unsigned long long)base,
		         (unsigned long long)final, (unsigned)nv);
		accMark(m);
	}
	if (!vp) {
		char m[128];
		snprintf(m, sizeof(m), "mpfix:novram n=%u ctl=%x base=%llx",
		         (unsigned)nv, (unsigned)ctl, (unsigned long long)base);
		accMark(m);
	}
	return r;
}
static bool patchMapProcFix(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoVramFix || gNoMapProcFix) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t stock14[14] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56,
		0x41, 0x54, 0x53, 0x49, 0x89, 0xCF
	};
	static const uint8_t cont3[3] = { 0x49, 0x89, 0xD4 };
	const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)(x + 0x82aeeULL);
	for (unsigned i = 0; i < sizeof(stock14); i++)
		if (t[i] != stock14[i]) {
			snprintf(dbg, dbgLen, "stock 82aee+%u=0x%02x", i, (unsigned)t[i]);
			return false;
		}
	const volatile uint8_t *c = (const volatile uint8_t *)(uintptr_t)(x + 0x82afcULL);
	for (unsigned i = 0; i < sizeof(cont3); i++)
		if (c[i] != cont3[i]) {
			snprintf(dbg, dbgLen, "cont 82afc+%u=0x%02x", i, (unsigned)c[i]);
			return false;
		}
	gMapProcCont = x + 0x82afcULL;   // antes de instalar el salto; continuacion real de 0x82aee
	if (!rcePatchJump(x + 0x82aeeULL, stock14, sizeof(stock14),
	                  (void *)(uintptr_t)&rceMapProc, dbg, dbgLen))
		return false;
	return true;
}

// ---------------------------------------------------------------------------
// HUECOS POR IMPLEMENTAR (ver TAREAS.md). Cada funcion se llama desde el hilo de parches
// en el mismo orden en que aparece aqui. Hoy no hacen nada y devuelven true.
// ---------------------------------------------------------------------------
static void    *gX5kImg;     // imagen de AMDRadeonX5000 en memoria (la fija el hilo de parches)
static uint64_t gX5Base;     // la misma direccion como entero
static bool tareaSalidas(uint64_t, char *dbg, size_t n)        { snprintf(dbg, n, "pendiente"); return true; }   // TAREA 1
static bool tareaMotorPantalla(uint64_t, char *dbg, size_t n)  { snprintf(dbg, n, "pendiente"); return true; }   // TAREA 2
static bool tareaAcelerador(uint64_t, char *dbg, size_t n)     { snprintf(dbg, n, "pendiente"); return true; }   // TAREA 3
static bool tareaFramebuffer(uint64_t, char *dbg, size_t n)    { snprintf(dbg, n, "pendiente"); return true; }   // TAREA 4
// Ficha 0017 (1B, Tarea 5): reconciliacion idempotente del IH de Renoir.
// Toma los registros de la ruta activa (OSSSYS 0x10A0, NBIO seg2 0xD20) y aplica
// solo las diferencias que importan: IH_CHICKEN bit4 MC_SPACE_GPA_ENABLE (D1),
// campos de Linux en IH_RB_CNTL preservando RB_SIZE/bit31/enables (D2),
// IH_INT_FLOOD_CNTL nibble bajo a 0 preservando bit4 (D8), IH_CLK_CTRL bit26
// espejo del bit27 (D9) y BIF_BX0_INTERRUPT_CNTL bits 0 y 3 a 0 sin escribir
// CNTL2 (D10). No toca base/RPTR/WPTR/WPTR_ADDR/doorbell/CNTL/CNTL2. Sin locks,
// alloc ni IOLog; solo escribe si el valor cambia. Escape -rceNoIhFix.
static bool gNoIhFix;
static volatile uint32_t gIhFixRun, gIhFixRep, gIhFixBad;
static void tareaInterrupciones(volatile uint32_t *r)
{
	if (gSleeping && !gNoIhFix && r) repSite(RP_S_IH);
	if (gNoIhFix || gSleeping || !r) return;
	if (gBar5Len <= 0x122cULL) return;
	__atomic_fetch_add(&gIhFixRun, 1u, __ATOMIC_RELAXED);
	uint32_t cntl = r[0x1120], chk = r[0x122c], fl = r[0x1175], clk = r[0x117b], nc = r[0xE11];
	if (cntl == 0xffffffffu || chk == 0xffffffffu || fl == 0xffffffffu || clk == 0xffffffffu) {
		__atomic_fetch_add(&gIhFixBad, 1u, __ATOMIC_RELAXED);
		return;
	}
	if (!(chk & 0x10u)) {
		r[0x122c] = chk | 0x10u;
		__atomic_fetch_add(&gIhFixRep, 1u, __ATOMIC_RELAXED);
	}
	uint32_t want = cntl & ~(0x70000000u | 0x0F400000u);
	want |= (1u << 28) | (1u << 20) | (1u << 21) | (1u << 8) | (1u << 16) | (1u << 7);
	if (want != cntl) {
		r[0x1120] = want;
		__atomic_fetch_add(&gIhFixRep, 1u, __ATOMIC_RELAXED);
	}
	if (fl & 0x0fu) {
		r[0x1175] = fl & ~0x0fu;
		__atomic_fetch_add(&gIhFixRep, 1u, __ATOMIC_RELAXED);
	}
	uint32_t wc = (clk & ~0x04000000u) | (((clk >> 27) & 1u) << 26);
	if (wc != clk) {
		r[0x117b] = wc;
		__atomic_fetch_add(&gIhFixRep, 1u, __ATOMIC_RELAXED);
	}
	if (nc != 0xffffffffu && (nc & 0x9u)) {
		r[0xE11] = nc & ~0x9u;
		__atomic_fetch_add(&gIhFixRep, 1u, __ATOMIC_RELAXED);
	}
}

// Ficha 0017 §5: registro minimo de latencia de AMDAccelChannel::waitForTimestamp
// (x5k 0xd3f6). Solo lectura, contadores atomicos; fase b = arranque (gWakeSeq==0),
// w = tras el primer despertar. Se instala tambien con -rceNoIhFix (control M0).
#define T5_SLOW_US 100000u
typedef struct T5Stat {
	volatile uint32_t n, fail, fast, slow, maxUs;
	volatile uint64_t sumUs;
} T5Stat;
static T5Stat gT5[2];
extern "C" uint64_t gT5WaitCont;
uint64_t gT5WaitCont;
extern "C" uint64_t rceT5WaitOrig(void *self, uint32_t ts);
extern "C" uint64_t rceT5Wait(void *self, uint32_t ts);
__asm__(
	".text\n"
	".globl _rceT5WaitOrig\n_rceT5WaitOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gT5WaitCont(%rip)\n");
static inline void t5Add32(volatile uint32_t *p)
{
	__atomic_fetch_add(p, 1u, __ATOMIC_RELAXED);
}
extern "C" uint64_t rceT5Wait(void *self, uint32_t ts)
{
	uint32_t ph = gWakeSeq ? 1u : 0u;
	bool fast = false;
	if (self) {
		void *pp = *(void *volatile *)((uint8_t *)self + 0x1b0);
		if (pp) {
			uint32_t cur = *(volatile uint32_t *)pp;
			if ((int32_t)(ts - cur) <= 0) fast = true;
		}
	}
	if (fast) {
		t5Add32(&gT5[ph].fast);
		uint64_t r = rceT5WaitOrig(self, ts);
		if ((uint8_t)r == 0) t5Add32(&gT5[ph].fail);
		return r;
	}
	uint64_t t0 = mach_absolute_time();
	uint64_t r = rceT5WaitOrig(self, ts);
	uint64_t t1 = mach_absolute_time();
	uint64_t ns = 0;
	absolutetime_to_nanoseconds(t1 - t0, &ns);
	uint64_t us64 = ns / 1000ULL;
	uint32_t us = us64 > 0xffffffffULL ? 0xffffffffu : (uint32_t)us64;
	T5Stat *s = &gT5[ph];
	t5Add32(&s->n);
	__atomic_fetch_add(&s->sumUs, (uint64_t)us, __ATOMIC_RELAXED);
	uint32_t old = __atomic_load_n(&s->maxUs, __ATOMIC_RELAXED);
	while (us > old && !__atomic_compare_exchange_n(&s->maxUs, &old, us, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) { }
	if (us >= T5_SLOW_US) t5Add32(&s->slow);
	if ((uint8_t)r == 0) t5Add32(&s->fail);
	return r;
}
static void t5Format(char *out, size_t cap)
{
	if (!out || cap == 0) return;
	uint32_t n[2], mx[2], f[2], fa[2], sl[2], av[2];
	for (unsigned i = 0; i < 2; i++) {
		n[i] = __atomic_load_n(&gT5[i].n, __ATOMIC_RELAXED);
		mx[i] = __atomic_load_n(&gT5[i].maxUs, __ATOMIC_RELAXED);
		f[i] = __atomic_load_n(&gT5[i].fail, __ATOMIC_RELAXED);
		fa[i] = __atomic_load_n(&gT5[i].fast, __ATOMIC_RELAXED);
		sl[i] = __atomic_load_n(&gT5[i].slow, __ATOMIC_RELAXED);
		uint64_t sum = __atomic_load_n(&gT5[i].sumUs, __ATOMIC_RELAXED);
		uint64_t a = n[i] ? sum / n[i] : 0;
		av[i] = a > 0xffffffffULL ? 0xffffffffu : (uint32_t)a;
	}
	snprintf(out, cap,
	         "t5:[fix=%s rep=%u bad=%u run=%u b=%u/%u/%u/%u/%u/%u w=%u/%u/%u/%u/%u/%u]",
	         gNoIhFix ? "off" : "on",
	         (unsigned)__atomic_load_n(&gIhFixRep, __ATOMIC_RELAXED),
	         (unsigned)__atomic_load_n(&gIhFixBad, __ATOMIC_RELAXED),
	         (unsigned)__atomic_load_n(&gIhFixRun, __ATOMIC_RELAXED),
	         (unsigned)n[0], (unsigned)av[0], (unsigned)mx[0], (unsigned)f[0], (unsigned)fa[0], (unsigned)sl[0],
	         (unsigned)n[1], (unsigned)av[1], (unsigned)mx[1], (unsigned)f[1], (unsigned)fa[1], (unsigned)sl[1]);
}
static bool patchT5Hook(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t s12[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54 };
	static const uint8_t cont5[5] = { 0x53, 0x48, 0x83, 0xEC, 0x38 };
	const volatile uint8_t *c = (const volatile uint8_t *)(uintptr_t)(x + 0xd402ULL);
	for (unsigned i = 0; i < sizeof(cont5); i++)
		if (c[i] != cont5[i]) {
			snprintf(dbg, dbgLen, "cont d402+%u=0x%02x", i, (unsigned)c[i]);
			return false;
		}
	gT5WaitCont = x + 0xd402ULL;
	return rcePatchJump(x + 0xd3f6ULL, s12, sizeof(s12), (void *)(uintptr_t)&rceT5Wait, dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// Ficha 0020 (c): gancho P2 fail-closed sobre
// AMDRadeonX5000_AMDHWDisplay::getDisplayPipeTransactionFlip (X5000+0x4fe82).
// 12 B stock 55 48 89 E5 41 57 41 56 41 55 41 54, continuacion 0x4fe8e = 0x53;
// si no coinciden no se instala (pantalla:FAIL ...). Solo lectura: copia campos a
// buffers estaticos, sin locks, allocs ni NVRAM; conserva argumentos y retorno.
// Firma (c++filt): bool (unsigned fbIndex, IOAccelResource2* res1, IOAccelResource2*,
// _eAMDSwapInterval, _AMD_PIPE_FLIP*, bool, PipeRotation, _AMD_PIPE_FLIP*).
// Ficha 0022 (p2): tras rceP2Orig con ret!=0 copia de solo lectura la lista
// _AMD_SET_REG_ del flip Legacy (flip+0x5==0) a estaticos; publica renoirlab-p2list.
// ---------------------------------------------------------------------------
static bool gPantOn;                    // -rcePantalla (ficha 0020 (b)/(c))
// Ficha 0026: Flip Option 1 (ON por defecto desde la 0038 A; -rceNoFlipOpt1 lo apaga) y estado del cambio fail-closed
// Flip Option 1 X5000->X6000FB (ver bloque de funciones tras patchP2Hook).
static bool gFlipOpt1;                  // -rceNoFlipOpt1 lo apaga (ficha 0026; ON por defecto)
static volatile int gFlipOpt1VerOk, gFlipOpt1PatchOk, gFlipOpt1DalOk, gFlipOpt1Ready;
static volatile int gFlipOpt1DalRestoreFail;
static volatile uint32_t gFlipOpt1DalReject;   // rechazos de la guarda DAL en rceP2
static volatile int gDalUpdHookOk;             // 1 = slot fb+0x29e198 -> rceDalUpd
static volatile uint32_t gDalUpdCalls, gDalUpdLast, gDalUpdErr;
static uint32_t (* volatile gDalUpdOrig)(void *, const void *, const void *);
static bool flipOpt1DalGuard(uint32_t fbIndex);
// Ficha 0027: la cadena (i)-(iv) corre una sola vez en la primera llamada util de rceP2.
// Once: 0=pendiente, 1=en curso, 2=terminada. Step: 0 no ejecutado, 1 run, 2 i, 3 ii,
// 4 iib, 5 iii, 6 iv, 7 ok (paso donde fallo, o ok). Why: motivo/valores, buffer estatico.
static volatile int gFlipOpt1Once;
static volatile int gFlipOpt1Step;
static volatile uint32_t gFlipOpt1Skip;
static char gFlipOpt1Why[96];
static void flipOpt1Chain(void *self, uint64_t fbObj);
static uint64_t flipOpt1FbObj(void);   // gFbObjV (definido mas abajo)
#define P2_FIRST 8u
#define P2_FMAX  64u
typedef struct P2Rec {
	uint32_t fb;
	uint8_t fmt;
	uint64_t res1;
	uint8_t hasRes;
	uint8_t fl8;
	uint8_t d8;
	uint8_t dispA;
	uint8_t b518;
	uint8_t ret;
} P2Rec;
static volatile int gP2On;
static char gP2FailMsg[128];
static volatile uint32_t gP2Calls, gP2Ret0, gP2Ret1;
static P2Rec gP2First[P2_FIRST];
static P2Rec gP2Fail[P2_FMAX];
// Ficha 0022 (p2): captura estatica de la lista Legacy por fbIndex (0..3), N<=16.
// Solo se leen bytes de flip con lecturas volatiles acotadas (flip+0x5, +0x8,
// +0x10+i*8 y +0x14+i*8, i<n<=count<=66); no se escribe memoria de Apple, no se
// toca MMIO ni se usan locks/allocs/NVRAM en el hook (solo atomicos).
#define P2_LIST_FB 4u
#define P2_LIST_N 16u
#define P2_LIST_MAX 66u
typedef struct P2ListEntry {
	uint32_t reg;
	uint32_t val;
} P2ListEntry;
typedef struct P2ListCap {
	uint32_t fb;
	uint32_t count;
	uint32_t n;
	uint8_t ok;        // 1 = captura hecha
	uint8_t why;       // 1=ok, 2=no-Legacy, 3=count fuera de 1..66, 4=puntero nulo/no canonico, 5=ya capturado
	P2ListEntry e[P2_LIST_N];
} P2ListCap;
static P2ListCap gP2List[P2_LIST_FB];
static volatile int gP2ListTaken[P2_LIST_FB];
static volatile uint32_t gP2ListLegacy, gP2ListCaps, gP2ListSkips, gP2ListNonLegacy;
static void p2ListWhy(uint32_t fbIndex, uint32_t count, uint8_t why)
{
	if (gP2ListTaken[fbIndex] || gP2List[fbIndex].ok) return;
	gP2List[fbIndex].fb = fbIndex;
	gP2List[fbIndex].count = count;
	gP2List[fbIndex].n = 0;
	gP2List[fbIndex].why = why;
}
static void p2ListCapture(uint32_t fbIndex, void *flip)
{
	if (!gPantOn || !gP2On) return;
	if (fbIndex >= P2_LIST_FB) { __sync_fetch_and_add(&gP2ListSkips, 1u); return; }
	if (!flip || (uintptr_t)flip < 0xFFFF000000000000ULL) {
		p2ListWhy(fbIndex, 0, 4);
		__sync_fetch_and_add(&gP2ListSkips, 1u);
		return;
	}
	const uint8_t fopt = *(const volatile uint8_t *)((const uint8_t *)flip + 0x5);
	if (fopt != 0) {
		__sync_fetch_and_add(&gP2ListNonLegacy, 1u);
		p2ListWhy(fbIndex, 0, 2);
		__sync_fetch_and_add(&gP2ListSkips, 1u);
		return;
	}
	__sync_fetch_and_add(&gP2ListLegacy, 1u);
	if (gP2ListTaken[fbIndex]) {
		__sync_fetch_and_add(&gP2ListSkips, 1u);   // why=5: ya capturado o en curso
		return;
	}
	const uint32_t count = *(const volatile uint32_t *)((const uint8_t *)flip + 0x8);
	if (count < 1u || count > P2_LIST_MAX) {
		p2ListWhy(fbIndex, count, 3);
		__sync_fetch_and_add(&gP2ListSkips, 1u);
		return;
	}
	if (!__sync_bool_compare_and_swap(&gP2ListTaken[fbIndex], 0, 1)) {
		__sync_fetch_and_add(&gP2ListSkips, 1u);
		return;
	}
	uint32_t n = count < P2_LIST_N ? count : P2_LIST_N;
	P2ListCap *c = &gP2List[fbIndex];
	c->fb = fbIndex;
	c->count = count;
	c->n = n;
	c->why = 1;
	for (uint32_t i = 0; i < n; i++) {
		const volatile uint8_t *p = (const volatile uint8_t *)flip + 0x10u + (size_t)i * 8u;
		c->e[i].reg = *(const volatile uint32_t *)(p);
		c->e[i].val = *(const volatile uint32_t *)(p + 4u);
	}
	__sync_synchronize();
	c->ok = 1;
	__sync_fetch_and_add(&gP2ListCaps, 1u);
}
extern "C" uint64_t gP2Cont;
uint64_t gP2Cont;
extern "C" uint8_t rceP2Orig(void *self, uint32_t fbIndex, void *res1, void *res2,
                             uint32_t swapIv, void *flip, bool flag7, uint32_t rotation, void *flip9);
extern "C" uint8_t rceP2(void *self, uint32_t fbIndex, void *res1, void *res2,
                         uint32_t swapIv, void *flip, bool flag7, uint32_t rotation, void *flip9);
__asm__(
	".text\n"
	".globl _rceP2Orig\n_rceP2Orig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gP2Cont(%rip)\n");
static inline uint8_t p2B(const void *base, size_t off)
{
	return *(const volatile uint8_t *)((const uint8_t *)base + off);
}
extern "C" uint8_t rceP2(void *self, uint32_t fbIndex, void *res1, void *res2,
                         uint32_t swapIv, void *flip, bool flag7, uint32_t rotation, void *flip9)
{
	// Ficha 0027: cadena (i)-(iv) una sola vez, antes del bloque 0x518. Pre-chequeo de
	// solo lectura (no consume Once): objeto fb y su helper +0x8a50 deben existir.
	if (gFlipOpt1 && self && __atomic_load_n(&gFlipOpt1Once, __ATOMIC_ACQUIRE) == 0) {
		uint64_t fbo = flipOpt1FbObj();
		if (!fbo || !gHwBase || !*(volatile uint64_t *)(uintptr_t)(fbo + 0x8a50)) {
			__atomic_fetch_add(&gFlipOpt1Skip, 1u, __ATOMIC_RELAXED);
		} else if (__sync_bool_compare_and_swap(&gFlipOpt1Once, 0, 1)) {
			flipOpt1Chain(self, fbo);
			__atomic_store_n(&gFlipOpt1Once, 2, __ATOMIC_RELEASE);
		}
	}
	// Ficha 0026 (iii): con el cambio verificado y gFlipOpt1Ready=1, encender
	// display+0x518 bit0 al inicio de rceP2 (antes de leer b518) solo si DAL esta
	// vivo; si no, no se enciende y se cuenta el rechazo. Con -rceNoFlipOpt1 o con
	// cualquier fallo previo gFlipOpt1Ready=0 y no se toca nada.
	if (self && __atomic_load_n(&gFlipOpt1Ready, __ATOMIC_ACQUIRE)) {
		if (flipOpt1DalGuard(fbIndex))
			*(volatile uint8_t *)((uint8_t *)self + 0x518) |= 1;
		else
			__atomic_fetch_add(&gFlipOpt1DalReject, 1u, __ATOMIC_RELAXED);
	}
	P2Rec r;
	memset(&r, 0, sizeof(r));
	r.fb = fbIndex;
	r.res1 = (uint64_t)(uintptr_t)res1;
	r.hasRes = res1 != nullptr ? 1 : 0;
	if (res1) {   // solo desreferenciar si res1 != NULL (apple/x5k.s:88680-88681)
		r.fmt = p2B(res1, 0x1b4);   // byte: movzbl 0x1b4(%rax),%ecx (apple/x5k.s:88910)
		r.fl8 = p2B(res1, 0x1b8);
		r.d8 = p2B(res1, 0xd8);
	}
	if (self) {
		// Getter del slot 0x190 (0x60fa8, x5k.s:110980-110988): display+0x40 es un puntero
		// a la tabla de stride 0xd0; el byte activo es *(u8*)(tabla + fbIndex*0xd0 + 1) & 1.
		const uint8_t *tbl = (const uint8_t *)(uintptr_t)*(const volatile uint64_t *)((const uint8_t *)self + 0x40);
		if (tbl) r.dispA = (uint8_t)(p2B(tbl, (size_t)fbIndex * 0xd0 + 1) & 1u);
		r.b518 = (uint8_t)(p2B(self, 0x518) & 1u);
	}
	uint8_t ret = rceP2Orig(self, fbIndex, res1, res2, swapIv, flip, flag7, rotation, flip9);
	r.ret = ret ? 1 : 0;
	uint32_t ci = __sync_fetch_and_add(&gP2Calls, 1u);
	if (ci < P2_FIRST) gP2First[ci] = r;
	if (!r.ret) {
		uint32_t fi = __sync_fetch_and_add(&gP2Ret0, 1u);
		if (fi < P2_FMAX) gP2Fail[fi] = r;
	} else {
		__sync_fetch_and_add(&gP2Ret1, 1u);
		p2ListCapture(fbIndex, flip);   // ficha 0022 (p2): solo lectura tras el original
	}
	return ret;
}
static bool patchP2Hook(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (!gPantOn && !gFlipOpt1) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t target = collectionBase + kX5000Vmaddr + 0x4fe82ULL;
	static const uint8_t stock[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54 };
	const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)target;
	for (unsigned i = 0; i < sizeof(stock); i++)
		if (t[i] != stock[i]) {
			snprintf(dbg, dbgLen, "p2stock+%u=0x%02x", i, (unsigned)t[i]);
			return false;
		}
	const uint8_t cont = *(const volatile uint8_t *)(uintptr_t)(target + 12);
	if (cont != 0x53) {
		snprintf(dbg, dbgLen, "p2cont4fe8e=0x%02x", (unsigned)cont);
		return false;
	}
	gP2Cont = target + 12;
	char d[64] = {0};
	if (!rcePatchJump(target, stock, sizeof(stock), (void *)(uintptr_t)&rceP2, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "p2patch %s", d);
		return false;
	}
	gP2On = 1;
	return true;
}

// ---------------------------------------------------------------------------
// Ficha 0031: sonda pasiva H6 del bloque rapido de dcn21_validate_bandwidth_fp (-rceH6, OFF por
// defecto). Tres hooks de entrada (0x14e7cc dml_get_voltage_level, 0xae368 split_stream_for_odm,
// 0xaf7d9 validate_dsc) que solo anotan cuando la direccion de retorno es la del bloque rapido, y
// un stub de 16 B en 0x15e662 (bloque comun de fallo) con captura unica. Sin IOLog/NVRAM/locks/
// allocs/float dentro de hooks y stub; se publica desde el hilo de dump (h6Publish).
// Instalacion todo o nada: prevalidacion de los 4 puntos, 3 hooks, y al final el stub; si algo
// falla se deshace todo en orden inverso con relectura. El parche de 16 B nunca queda a medias.
static bool gH6On;
extern "C" uint64_t gH6VlCont, gH6OdmCont, gH6DscCont, gH6StubCont;
uint64_t gH6VlCont, gH6OdmCont, gH6DscCont, gH6StubCont;
static uint64_t gH6Fb;
static volatile uint32_t gH6Vl1, gH6Vl2, gH6Tag, gH6Pipe;     // anotaciones de los hooks
static volatile int gH6Cap;                                    // 0 libre, 1 capturando, 2 completa
static struct { uint32_t br, vl1, vl2, nst, p2, pipe, st, idx; uint64_t abs; } gH6C;
static volatile uint32_t gH6Why;      // 0 = ok; N (1..4) = punto que fallo
static volatile int gH6Tried, gH6RestoreFail;
#define H6_SENT 0xFFFFFFFFu

// Trampolines Orig: ejecutan el prologo de 12 B (push rbp; mov rbp,rsp; push r15; r14; r13; r12) y
// saltan a target+12 (que es push rbx en los tres).
extern "C" uint64_t rceH6VlOrig(void *a, void *b, void *c, void *d, void *e, void *f);
extern "C" uint64_t rceH6OdmOrig(void *a, void *b, void *c, void *d, void *e, void *f);
extern "C" uint64_t rceH6DscOrig(void *a, void *b, void *c, void *d, void *e, void *f);
__asm__(
	".text\n"
	".globl _rceH6VlOrig\n_rceH6VlOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gH6VlCont(%rip)\n"
	".globl _rceH6OdmOrig\n_rceH6OdmOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gH6OdmCont(%rip)\n"
	".globl _rceH6DscOrig\n_rceH6DscOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gH6DscCont(%rip)\n");

// dml_get_voltage_level(dml=ctx+0x2350, pipes, vlevel_in(edx)): retornos de 0x15e21a (vl1) y 0x15e242 (vl2).
extern "C" uint64_t rceH6Vl(void *a, void *b, void *c, void *d, void *e, void *f)
{
	uint64_t ra = (uint64_t)(uintptr_t)__builtin_return_address(0);
	uint64_t r = rceH6VlOrig(a, b, c, d, e, f);
	if (ra == gH6Fb + 0x15e21aULL) {
		gH6Tag = 0;
		gH6Vl2 = H6_SENT;
		gH6Pipe = (uint32_t)(uintptr_t)c;
		gH6Vl1 = (uint32_t)r;
	} else if (ra == gH6Fb + 0x15e242ULL) {
		gH6Pipe = (uint32_t)(uintptr_t)c;
		gH6Vl2 = (uint32_t)r;
	}
	return r;
}
// dcn20_split_stream_for_odm: false desde 0x15e41d (odm1) o 0x15e4fd (odm2).
extern "C" uint64_t rceH6Odm(void *a, void *b, void *c, void *d, void *e, void *f)
{
	uint64_t ra = (uint64_t)(uintptr_t)__builtin_return_address(0);
	uint64_t r = rceH6OdmOrig(a, b, c, d, e, f);
	if ((uint8_t)r == 0) {
		if (ra == gH6Fb + 0x15e41dULL) gH6Tag = 1;
		else if (ra == gH6Fb + 0x15e4fdULL) gH6Tag = 2;
	}
	return r;
}
// 0xaf7d9 (dcn20_validate_dsc): false desde 0x15e61d.
extern "C" uint64_t rceH6Dsc(void *a, void *b, void *c, void *d, void *e, void *f)
{
	uint64_t ra = (uint64_t)(uintptr_t)__builtin_return_address(0);
	uint64_t r = rceH6DscOrig(a, b, c, d, e, f);
	if ((uint8_t)r == 0 && ra == gH6Fb + 0x15e61dULL) gH6Tag = 3;
	return r;
}

// Captura unica desde el stub de 0x15e662 (ctx = r12 de dcn21_validate_bandwidth_fp).
// br: 0 vlevel, 1 mpo, 2 odm1, 3 odm2, 4 dsc, 5 other.
extern "C" void rceH6Cap(void *ctx)
{
	if (gH6Cap) return;
	if (__sync_val_compare_and_swap(&gH6Cap, 0, 1) != 0) return;
	const volatile uint8_t *c = (const volatile uint8_t *)ctx;
	uint32_t nst = *(const volatile uint32_t *)(c + 0x2820);
	uint32_t p2  = *(const volatile uint32_t *)(c + 0x2974);
	uint32_t idx = *(const volatile uint32_t *)(c + 0x2e50);
	uint32_t st  = *(const volatile uint32_t *)(c + 0x54d8 + 4ULL * idx);
	uint32_t v1 = gH6Vl1, v2 = gH6Vl2, tag = gH6Tag;
	if (v2 == H6_SENT && p2 == 1) v2 = v1;     // el reintento no ocurrio: decide vl1
	uint32_t br = 5;
	if (nst != 0 && v1 != H6_SENT && v2 != H6_SENT) {
		if (v2 > nst) br = (tag == 0) ? 0 : 5;
		else if (tag == 0) br = 1;
		else if (tag == 1) br = 2;
		else if (tag == 2) br = 3;
		else if (tag == 3) br = 4;
	}
	gH6C.br = br; gH6C.vl1 = v1; gH6C.vl2 = v2; gH6C.nst = nst; gH6C.p2 = p2;
	gH6C.pipe = gH6Pipe; gH6C.st = st; gH6C.idx = idx; gH6C.abs = mach_absolute_time();
	__sync_synchronize();
	gH6Cap = 2;
}
// Stub de 0x15e662: llega por jmp (rsp alineado a 16 como en la funcion), rax/rdi muertos. Llama a la
// captura (callee-saved intactos), ejecuta las dos instrucciones sustituidas y vuelve a 0x15e672.
extern "C" void rceH6Stub(void);
__asm__(
	".text\n"
	".globl _rceH6Stub\n_rceH6Stub:\n"
	"	movq %r12, %rdi\n"
	"	callq _rceH6Cap\n"
	"	movl 0x2e50(%r12), %eax\n"
	"	movl 0x54d8(%r12,%rax,4), %edi\n"
	"	jmpq *_gH6StubCont(%rip)\n");

// Escritura cruda por el mapa fisico (palabras de 8 B, lectura-modificacion-escritura) sin
// verificar los bytes previos; sirve para parchear y para restaurar.
static void h6Raw(uint64_t target, const uint8_t *repl, unsigned len)
{
	unsigned ppn = pmap_find_phys(kernel_pmap, target);
	if (!ppn) return;
	uint64_t paddr = ((uint64_t)ppn << 12) | (target & 0xFFFULL);
	for (unsigned i = 0; i < len; ) {
		uint64_t va = target + i;
		uint64_t wordVa = va & ~7ULL;
		unsigned off = (unsigned)(va - wordVa);
		unsigned n = 8 - off;
		if (n > len - i) n = len - i;
		uint64_t word = ml_phys_read_double(paddr - (target - wordVa));
		for (unsigned j = 0; j < n; j++) {
			unsigned shift = 8 * (off + j);
			word = (word & ~(0xFFULL << shift)) | ((uint64_t)repl[i + j] << shift);
		}
		ml_phys_write_double(paddr - (target - wordVa), word);
		i += n;
	}
}
static bool h6Same(uint64_t target, const uint8_t *b, unsigned len)
{
	const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)target;
	for (unsigned i = 0; i < len; i++) if (t[i] != b[i]) return false;
	return true;
}
// Restaura bytes stock y los relee; false si no quedaron confirmados.
static bool h6Restore(uint64_t target, const uint8_t *stock, unsigned len)
{
	h6Raw(target, stock, len);
	return h6Same(target, stock, len);
}
// Parche de 16 B (movabs rax,stub; jmp rax; 4 NOP) en dos palabras de 8 B: o completo o stock exacto.
static bool h6Patch16(uint64_t target, const uint8_t *stock, void *stub)
{
	uint8_t code[16];
	code[0] = 0x48; code[1] = 0xB8;
	uint64_t a = (uint64_t)(uintptr_t)stub;
	for (unsigned i = 0; i < 8; i++) code[2 + i] = (uint8_t)(a >> (8 * i));
	code[10] = 0xFF; code[11] = 0xE0;
	code[12] = code[13] = code[14] = code[15] = 0x90;
	h6Raw(target, code, 8);
	if (h6Same(target, code, 8)) {
		h6Raw(target + 8, code + 8, 8);
		if (h6Same(target, code, 16)) return true;
	}
	// fallo en alguna palabra: volver a stock exacto (primera palabra y despues la segunda) y releer
	bool r1 = h6Restore(target, stock, 8);
	bool r2 = h6Restore(target + 8, stock + 8, 8);
	if (!(r1 && r2 && h6Same(target, stock, 16))) gH6RestoreFail = 1;
	return false;
}
static bool h6Install(uint64_t collectionBase)
{
	static const uint8_t pro[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54 };
	static const uint8_t st16[16] = { 0x41, 0x8B, 0x84, 0x24, 0x50, 0x2E, 0x00, 0x00,
	                                  0x41, 0x8B, 0xBC, 0x84, 0xD8, 0x54, 0x00, 0x00 };
	const uint64_t fb = collectionBase + kFbCollectionVmaddr;
	const uint64_t tg[4] = { fb + 0x14e7ccULL, fb + 0xae368ULL, fb + 0xaf7d9ULL, fb + 0x15e662ULL };
	void *const fn[3] = { (void *)(uintptr_t)&rceH6Vl, (void *)(uintptr_t)&rceH6Odm, (void *)(uintptr_t)&rceH6Dsc };
	gH6Tried = 1;
	gH6Fb = fb;
	gH6Vl1 = H6_SENT; gH6Vl2 = H6_SENT; gH6Tag = 0; gH6Pipe = 0;
	gH6VlCont = tg[0] + 12; gH6OdmCont = tg[1] + 12; gH6DscCont = tg[2] + 12;
	gH6StubCont = tg[3] + 16;
	// Prevalidacion de los 4 puntos antes de escribir nada.
	for (unsigned p = 0; p < 3; p++)
		if (!h6Same(tg[p], pro, 12) || *(const volatile uint8_t *)(uintptr_t)(tg[p] + 12) != 0x53) {
			gH6Why = p + 1; return false;
		}
	if (!h6Same(tg[3], st16, 16) || *(const volatile uint8_t *)(uintptr_t)(tg[3] + 16) != 0xE8) {
		gH6Why = 4; return false;
	}
	// Tres hooks y al final el stub (solo si los tres quedaron bien).
	int failed = -1;
	for (unsigned p = 0; p < 3; p++) {
		char d[64];
		if (!rcePatchJump(tg[p], pro, 12, fn[p], d, sizeof(d))) { failed = (int)p; break; }
	}
	if (failed < 0 && !h6Patch16(tg[3], st16, (void *)(uintptr_t)&rceH6Stub)) failed = 3;
	if (failed < 0) return true;
	// Deshacer en orden inverso (el stub ya queda stock dentro de h6Patch16); el hook que fallo
	// tambien se restaura: la prevalidacion garantiza que sus bytes eran stock.
	for (int p = (failed < 3 ? failed : 2); p >= 0; p--)
		if (!h6Restore(tg[p], pro, 12)) gH6RestoreFail = 1;
	gH6Why = (uint32_t)failed + 1;
	return false;
}

// ---------------------------------------------------------------------------
// Ficha 0026: cambio fail-closed Flip Option 1 (ON por defecto; -rceNoFlipOpt1 lo apaga).
// Orden fijo (i)->(ii)->(ii-b)->(iii)->(iv):
//   (i)   verifica vtable 0x242830 == x+0x62c08, vecinos 0x242800/0x242808,
//         bytes stock de x+0x62c08 y x+0x62c00 (no se parchea) y que x+0x62c10
//         es otra funcion; si falla no escribe nada.
//   (ii)  parchea x+0x62c08 con rcePatchBytes 8 B a mov eax,1; ret; nop; nop
//         (NO rcePatchJump de 12 B, que pisaria 0x62c10; retorno 1, NO 2).
//   (ii-b) contador read-only de updateSurfaceInfo en el slot de vtable
//         fb+0x29e198 (== fb+0x4a190): rcePatchBytes 8 B a rceDalUpd, que solo
//         suma atomicos y devuelve el retorno exacto del original; publica
//         renoirlab-dalupd.
//   (iii) instala el wrapper P2 (unico dueno de x+0x4fe82) y exige p2Ok y
//         gP2On==1; si falla restaura 0x62c08 y fb+0x29e198 con relectura.
//   (iv)  cualquier fallo deja 0x518=0 (never Ready=1) y 0x258/0x29e198 en stock.
// Fuente: ficha 0026 §0/§5; bytes en apple/AMDRadeonX5000:0x62c00-0x62c2f y
// apple/AMDRadeonX6000Framebuffer:0x4a190-0x4a1bf,0x29e198.
// ---------------------------------------------------------------------------
extern "C" uint32_t rceDalUpd(void *self, const void *plane, const void *path)
{
	__atomic_fetch_add(&gDalUpdCalls, 1u, __ATOMIC_RELAXED);
	uint32_t (*orig)(void *, const void *, const void *) = gDalUpdOrig;
	uint32_t r = orig(self, plane, path);
	__atomic_store_n(&gDalUpdLast, r, __ATOMIC_RELAXED);
	if (r != 0) __atomic_fetch_add(&gDalUpdErr, 1u, __ATOMIC_RELAXED);
	return r;
}

static inline bool flipOpt1Canon(uint64_t p) { return p >= 0xFFFF800000000000ULL; }

static bool flipOpt1Verify(uint64_t collectionBase, void *self, uint64_t fbObj, char *dbg, size_t dbgLen)
{
	const uint64_t x = collectionBase + kX5000Vmaddr;
	const uint64_t vt = x + 0x242830ULL;
	const uint64_t f = x + 0x62c08ULL;
	static const uint8_t stock8[8] = { 0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3 };
	static const uint8_t nextProl[7] = { 0x55, 0x48, 0x89, 0xE5, 0x48, 0x8D, 0x3D };
	(void)vt;
	// Ficha 0027 (i): vtable REAL del objeto vivo (con fixups ya aplicados).
	// vt == x+0x2425d8 (address point) y *(vt+0x258) == x+0x62c08.
	if (!self || !flipOpt1Canon((uint64_t)(uintptr_t)self)) {
		snprintf(dbg, dbgLen, "self=%llx", (unsigned long long)(uintptr_t)self);
		return false;
	}
	const uint64_t vtr = *(const volatile uint64_t *)self;
	if (vtr != x + 0x2425d8ULL) {
		snprintf(dbg, dbgLen, "vt=%llx exp=%llx x=%llx", (unsigned long long)vtr,
		         (unsigned long long)(x + 0x2425d8ULL), (unsigned long long)x);
		return false;
	}
	const uint64_t q = *(const volatile uint64_t *)(uintptr_t)(vtr + 0x258ULL);
	if (q != f) {
		snprintf(dbg, dbgLen, "vt258=%llx exp=%llx x=%llx", (unsigned long long)q,
		         (unsigned long long)f, (unsigned long long)x);
		return false;
	}
	// Ficha 0027 (i): objeto AmdDalHelper = *(fbObj+0x8a50) (fbObj = objeto servicio,
	// fbImg = imagen X6000FB); su vtable v2 debe ser fbImg+0x29e008 y *(v2+0x190) == fbImg+0x4a190.
	const uint64_t fbImg = gHwBase + kFbCollectionVmaddr;
	const uint64_t hlp = *(const volatile uint64_t *)(uintptr_t)(fbObj + 0x8a50ULL);
	if (!flipOpt1Canon(hlp)) {
		snprintf(dbg, dbgLen, "helper=%llx", (unsigned long long)hlp);
		return false;
	}
	const uint64_t v2 = *(const volatile uint64_t *)(uintptr_t)hlp;
	if (v2 != fbImg + 0x29e008ULL) {
		snprintf(dbg, dbgLen, "v2=%llx exp=%llx fb=%llx", (unsigned long long)v2,
		         (unsigned long long)(fbImg + 0x29e008ULL), (unsigned long long)fbImg);
		return false;
	}
	const uint64_t u = *(const volatile uint64_t *)(uintptr_t)(v2 + 0x190ULL);
	if (u != fbImg + 0x4a190ULL) {
		snprintf(dbg, dbgLen, "v2190=%llx exp=%llx fb=%llx", (unsigned long long)u,
		         (unsigned long long)(fbImg + 0x4a190ULL), (unsigned long long)fbImg);
		return false;
	}
	// Vecinos del vtable (apple/AMDRadeonX5000:0x242800/0x242808):
	// 0x242800 -> writeVblankFlipElement (x+0x6229e),
	// 0x242808 -> writeFlipParameters (x+0x627f8).
	if (*(const volatile uint64_t *)(uintptr_t)(x + 0x242800ULL) != x + 0x6229eULL ||
	    *(const volatile uint64_t *)(uintptr_t)(x + 0x242808ULL) != x + 0x627f8ULL) {
		snprintf(dbg, dbgLen, "vtvecinos");
		return false;
	}
	const volatile uint8_t *fp = (const volatile uint8_t *)(uintptr_t)f;
	for (unsigned i = 0; i < 8; i++)
		if (fp[i] != stock8[i]) {
			snprintf(dbg, dbgLen, "b62c08+%u=%02x", i, (unsigned)fp[i]);
			return false;
		}
	const volatile uint8_t *prev = (const volatile uint8_t *)(uintptr_t)(x + 0x62c00ULL);
	for (unsigned i = 0; i < 8; i++)
		if (prev[i] != stock8[i]) {
			snprintf(dbg, dbgLen, "b62c00+%u=%02x", i, (unsigned)prev[i]);
			return false;
		}
	const volatile uint8_t *next = (const volatile uint8_t *)(uintptr_t)(x + 0x62c10ULL);
	for (unsigned i = 0; i < 7; i++)
		if (next[i] != nextProl[i]) {
			snprintf(dbg, dbgLen, "b62c10+%u=%02x", i, (unsigned)next[i]);
			return false;
		}
	return true;
}

static bool flipOpt1Patch258(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	const uint64_t f = collectionBase + kX5000Vmaddr + 0x62c08ULL;
	static const uint8_t stock[8] = { 0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3 };
	static const uint8_t repl[8] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x90 };
	if (!rcePatchBytes(f, stock, repl, 8, dbg, dbgLen)) return false;
	const volatile uint8_t *fp = (const volatile uint8_t *)(uintptr_t)f;
	for (unsigned i = 0; i < 8; i++)
		if (fp[i] != repl[i]) {
			snprintf(dbg, dbgLen, "relectura+%u=%02x", i, (unsigned)fp[i]);
			return false;
		}
	gFlipOpt1PatchOk = 1;
	return true;
}

static bool flipOpt1Restore258(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	const uint64_t f = collectionBase + kX5000Vmaddr + 0x62c08ULL;
	static const uint8_t stock[8] = { 0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3 };
	static const uint8_t repl[8] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x90 };
	const volatile uint8_t *fp = (const volatile uint8_t *)(uintptr_t)f;
	bool isStock = true, isRepl = true;
	for (unsigned i = 0; i < 8; i++) {
		if (fp[i] != stock[i]) isStock = false;
		if (fp[i] != repl[i]) isRepl = false;
	}
	if (isStock) { gFlipOpt1PatchOk = 0; return true; }
	if (!isRepl) {
		snprintf(dbg, dbgLen, "b=0x%02x%02x", (unsigned)fp[0], (unsigned)fp[1]);
		return false;
	}
	if (!rcePatchBytes(f, repl, stock, 8, dbg, dbgLen)) return false;
	for (unsigned i = 0; i < 8; i++)
		if (fp[i] != stock[i]) {
			snprintf(dbg, dbgLen, "ver+%u=%02x", i, (unsigned)fp[i]);
			return false;
		}
	gFlipOpt1PatchOk = 0;
	return true;
}

static bool flipOpt1RestoreDalUpd(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	const uint64_t slot = collectionBase + kFbCollectionVmaddr + 0x29e198ULL;
	const uint64_t orig = collectionBase + kFbCollectionVmaddr + 0x4a190ULL;
	const uint64_t repl = (uint64_t)(uintptr_t)&rceDalUpd;
	uint64_t cur = *(const volatile uint64_t *)(uintptr_t)slot;
	if (cur == orig) { gDalUpdHookOk = 0; return true; }
	if (cur != repl) {
		snprintf(dbg, dbgLen, "slot=%llx", (unsigned long long)cur);
		return false;
	}
	uint8_t cur8[8], orig8[8];
	memcpy(cur8, &cur, 8);
	memcpy(orig8, &orig, 8);
	if (!rcePatchBytes(slot, cur8, orig8, 8, dbg, dbgLen)) return false;
	if (*(const volatile uint64_t *)(uintptr_t)slot != orig) {
		snprintf(dbg, dbgLen, "ver");
		return false;
	}
	gDalUpdHookOk = 0;
	return true;
}

static bool flipOpt1DalUpdInstall(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	const uint64_t fb = collectionBase + kFbCollectionVmaddr;
	const uint64_t slot = fb + 0x29e198ULL;
	const uint64_t orig = fb + 0x4a190ULL;
	static const uint8_t stock16[16] = { 0x55, 0x48, 0x89, 0xE5, 0x48, 0x85, 0xF6, 0x74,
	                                     0x1F, 0xB8, 0xD8, 0x02, 0x00, 0xE0, 0xF6, 0x87 };
	gFlipOpt1DalRestoreFail = 0;
	uint64_t q = *(const volatile uint64_t *)(uintptr_t)slot;
	if (q != orig) {
		snprintf(dbg, dbgLen, "slot=%llx", (unsigned long long)q);
		return false;
	}
	const volatile uint8_t *code = (const volatile uint8_t *)(uintptr_t)orig;
	for (unsigned i = 0; i < 16; i++)
		if (code[i] != stock16[i]) {
			snprintf(dbg, dbgLen, "b4a190+%u=%02x", i, (unsigned)code[i]);
			return false;
		}
	gDalUpdOrig = (uint32_t (*)(void *, const void *, const void *))(uintptr_t)orig;
	const uint64_t repl = (uint64_t)(uintptr_t)&rceDalUpd;
	uint8_t stock8[8], repl8[8];
	memcpy(stock8, &q, 8);
	memcpy(repl8, &repl, 8);
	bool ok = rcePatchBytes(slot, stock8, repl8, 8, dbg, dbgLen);
	if (ok && *(const volatile uint64_t *)(uintptr_t)slot != repl) ok = false;
	if (!ok) {
		char rd[64] = {0};
		if (!flipOpt1RestoreDalUpd(collectionBase, rd, sizeof(rd))) {
			gFlipOpt1DalRestoreFail = 1;
			snprintf(dbg, dbgLen, "restore %s", rd);
		}
		return false;
	}
	gDalUpdHookOk = 1;
	return true;
}


// Ficha 0027: cadena (i)->(ii)->(ii-b)->(iii)->(iv) de la 0026, ejecutada una sola vez
// (CAS en rceP2) con X5000/X6000FB ya cargados. Sin accMark/putNvram/IOLog/locks/allocs:
// el diagnostico va a gFlipOpt1Step/gFlipOpt1Why (buffer estatico, sin comas ni corchetes).
static void flipOpt1Fail(int step, const char *tag, const char *d)
{
	char w[sizeof(gFlipOpt1Why)];
	snprintf(w, sizeof(w), "%s %s", tag, d ? d : "");
	for (char *c = w; *c; c++)
		if (*c == ',' || *c == '[' || *c == ']' || *c == ';') *c = '_';
	memcpy(gFlipOpt1Why, w, sizeof(w));
	__atomic_store_n(&gFlipOpt1Step, step, __ATOMIC_RELAXED);
}
static void flipOpt1Undo(const char *tag, char *why, size_t whyLen)
{
	char rd[48] = {0};
	if (!flipOpt1Restore258(gHwBase, rd, sizeof(rd))) {
		size_t n = strlen(why);
		if (n < whyLen) snprintf(why + n, whyLen - n, " R258:%s", tag);
	}
	if (gDalUpdHookOk) {
		rd[0] = 0;
		if (!flipOpt1RestoreDalUpd(gHwBase, rd, sizeof(rd))) {
			size_t n = strlen(why);
			if (n < whyLen) snprintf(why + n, whyLen - n, " RDAL:%s", tag);
		}
	}
	gFlipOpt1DalOk = 0;
	gFlipOpt1Ready = 0;
}
static void flipOpt1Chain(void *self, uint64_t fbObj)
{
	char fd[96];
	const uint64_t cb = gHwBase;
	gFlipOpt1Ready = 0;
	__atomic_store_n(&gFlipOpt1Step, 1, __ATOMIC_RELAXED);
	// (i) verificar con los objetos vivos: solo lectura; si falla no se escribe nada.
	fd[0] = 0;
	if (!flipOpt1Verify(cb, self, fbObj, fd, sizeof(fd))) {
		gFlipOpt1VerOk = 0;
		flipOpt1Fail(2, "i", fd);
		return;
	}
	gFlipOpt1VerOk = 1;
	// Se rellena tambien en exito: valores leidos (vt258 y base x) para ver el delta.
	{
		const uint64_t x = cb + kX5000Vmaddr;
		const uint64_t vtr = *(const volatile uint64_t *)self;
		snprintf(gFlipOpt1Why, sizeof(gFlipOpt1Why), "vt258=%llx x=%llx",
		         (unsigned long long)*(const volatile uint64_t *)(uintptr_t)(vtr + 0x258ULL),
		         (unsigned long long)x);
	}
	// (ii) 0x62c08 -> mov eax,1; ret; nop; nop (8 B con rcePatchBytes).
	fd[0] = 0;
	if (!flipOpt1Patch258(cb, fd, sizeof(fd))) {
		flipOpt1Fail(3, "ii", fd);
		flipOpt1Undo("ii", gFlipOpt1Why, sizeof(gFlipOpt1Why));
		return;
	}
	// (ii-b) contador read-only de updateSurfaceInfo (slot fb+0x29e198).
	fd[0] = 0;
	if (!flipOpt1DalUpdInstall(cb, fd, sizeof(fd))) {
		gFlipOpt1DalOk = 0;
		flipOpt1Fail(4, gFlipOpt1DalRestoreFail ? "iib RESTORE" : "iib", fd);
		flipOpt1Undo("iib", gFlipOpt1Why, sizeof(gFlipOpt1Why));
		return;
	}
	gFlipOpt1DalOk = 1;
	// (iii) el wrapper P2 ya esta instalado (estamos dentro de rceP2): comprobar gP2On==1.
	if (gP2On != 1) {
		snprintf(fd, sizeof(fd), "gP2On=%d", (int)gP2On);
		flipOpt1Fail(5, "iii", fd);
		flipOpt1Undo("iii", gFlipOpt1Why, sizeof(gFlipOpt1Why));
		return;
	}
	// (iv) Ready solo si todo quedo consistente; RELEASE al final.
	if (!(gFlipOpt1VerOk && gFlipOpt1PatchOk && gFlipOpt1DalOk && gDalUpdHookOk)) {
		snprintf(fd, sizeof(fd), "v%d p%d d%d h%d", (int)gFlipOpt1VerOk, (int)gFlipOpt1PatchOk,
		         (int)gFlipOpt1DalOk, (int)gDalUpdHookOk);
		flipOpt1Fail(6, "iv", fd);
		flipOpt1Undo("iv", gFlipOpt1Why, sizeof(gFlipOpt1Why));
		return;
	}
	__atomic_store_n(&gFlipOpt1Step, 7, __ATOMIC_RELAXED);
	__atomic_store_n(&gFlipOpt1Ready, 1, __ATOMIC_RELEASE);
}




// ---------------------------------------------------------------------------
// Early accelerator probe (2026-12-09 18:20, diagnóstico del cuelgue de configureDevice).
//
// El boot del USB con el port completo siguió colgándose dentro de
// AMDGraphicsAccelerator::configureDevice (marcas start-in y cfgdev-in, sin cfgdev-out)
// antes de que apareciera ningún marcador del init de hardware/AddrLib. Este bloque marca
// el orden exacto de la parte temprana de configureDevice:
//   createStatisticsManager 0x5CA6 | createHWHandler 0x5CF0 |
//   createHWInterface 0x5D44 (crea el hardware y llama a hw->init) |
//   AMDGFX9Hardware::init 0x62D2E (antes de AMDHardware::init 0x71EDE, ya instrumentado).
// Todo opt-in con -rceAccEarly: sin ese boot-arg no se escribe nada.
// ---------------------------------------------------------------------------
static bool gAccEarly;
extern "C" uint64_t gStatCont, gHwhCont, gHwiCont, gGfxInitCont;
extern "C" uint64_t gRegBasesCont, gHwWarkCont, gSetVmCont, gCailCont;
uint64_t gStatCont, gHwhCont, gHwiCont, gGfxInitCont;
uint64_t gRegBasesCont, gHwWarkCont, gSetVmCont, gCailCont;
// 6 argumentos: los métodos init de AMD usan rdi/rsi/rdx/rcx/r8/r9 (self, pciDev,
// handler, &rev, &gart, &fbParams). Un wrapper C con menos argumentos perderia r8/r9
// y el callee veria punteros basura (panic 18:39: initializeTtl con gart=0x5000).
extern "C" uint64_t rceStatOrig(void *a, void *b, void *c, void *d, void *e, void *f);
extern "C" uint64_t rceHwhOrig(void *a, void *b, void *c, void *d, void *e, void *f);
extern "C" uint64_t rceHwiOrig(void *a, void *b, void *c, void *d, void *e, void *f);
extern "C" uint64_t rceGfxInitOrig(void *a, void *b, void *c, void *d, void *e, void *f);
extern "C" uint64_t rceRegBasesOrig(void *a, void *b, void *c, void *d, void *e, void *f);
extern "C" uint64_t rceHwWarkOrig(void *a, void *b, void *c, void *d, void *e, void *f);
extern "C" uint64_t rceSetVmOrig(void *a, void *b, void *c, void *d, void *e, void *f);
extern "C" uint64_t rceCailOrig(void *a, void *b, void *c, void *d, void *e, void *f);
__asm__(
	".text\n"
	".globl _rceStatOrig\n_rceStatOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r14\n pushq %rbx\n movq %rdi, %r14\n movl $0x40, %edi\n"
	"	jmpq *_gStatCont(%rip)\n"
	".globl _rceHwhOrig\n_rceHwhOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r14\n pushq %rbx\n movq %rdi, %r14\n movl $0x20, %edi\n"
	"	jmpq *_gHwhCont(%rip)\n"
	".globl _rceHwiOrig\n_rceHwiOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r12\n pushq %rbx\n subq $0x10, %rsp\n"
	"	jmpq *_gHwiCont(%rip)\n"
	".globl _rceGfxInitOrig\n_rceGfxInitOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gGfxInitCont(%rip)\n"
	".globl _rceRegBasesOrig\n_rceRegBasesOrig:\n"
	"	.byte 0x55,0x48,0x89,0xE5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,0x50\n"
	"	jmpq *_gRegBasesCont(%rip)\n"
	".globl _rceHwWarkOrig\n_rceHwWarkOrig:\n"
	"	.byte 0x55,0x48,0x89,0xE5,0x41,0x57,0x41,0x56,0x53,0x50,0x48,0x89,0xFB\n"
	"	jmpq *_gHwWarkCont(%rip)\n"
	".globl _rceSetVmOrig\n_rceSetVmOrig:\n"
	"	.byte 0x55,0x48,0x89,0xE5,0xB8,0x40,0x0B,0x00,0x00,0x48,0x03,0x87,0x88,0x03,0x00,0x00\n"
	"	jmpq *_gSetVmCont(%rip)\n"
	".globl _rceCailOrig\n_rceCailOrig:\n"
	"	.byte 0x55,0x48,0x89,0xE5,0x41,0x56,0x53,0x48,0x83,0xEC,0x60,0x48,0x89,0xFB\n"
	"	jmpq *_gCailCont(%rip)\n");

#define RCE_EARLY_HOOK(fname, orig, mark)                                                \
	extern "C" uint64_t fname(void *a, void *b, void *c, void *d, void *e, void *f)      \
	{                                                                                    \
		accMark(mark "-in");                                                             \
		uint64_t r = orig(a, b, c, d, e, f);                                             \
		char b2[48];                                                                     \
		snprintf(b2, sizeof(b2), "%s-out:%x", mark, (unsigned)(r & 0xffffffffULL));      \
		accMark(b2);                                                                     \
		return r;                                                                        \
	}
RCE_EARLY_HOOK(rceStat, rceStatOrig, "stat")
RCE_EARLY_HOOK(rceHwh, rceHwhOrig, "hwh")
RCE_EARLY_HOOK(rceHwi, rceHwiOrig, "hwi")
RCE_EARLY_HOOK(rceGfxInit, rceGfxInitOrig, "gfxinit")
RCE_EARLY_HOOK(rceRegBases, rceRegBasesOrig, "regbases")
RCE_EARLY_HOOK(rceHwWark, rceHwWarkOrig, "hwwark")
RCE_EARLY_HOOK(rceSetVm, rceSetVmOrig, "setvm")
RCE_EARLY_HOOK(rceCail, rceCailOrig, "cail")
#undef RCE_EARLY_HOOK

static bool patchAccelEarlyProbe(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (!gAccEarly) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t statP[15] = {0x55,0x48,0x89,0xE5,0x41,0x56,0x53,0x49,0x89,0xFE,0xBF,0x40,0x00,0x00,0x00};
	static const uint8_t hwhP[15]  = {0x55,0x48,0x89,0xE5,0x41,0x56,0x53,0x49,0x89,0xFE,0xBF,0x20,0x00,0x00,0x00};
	static const uint8_t hwiP[15]  = {0x55,0x48,0x89,0xE5,0x41,0x57,0x41,0x56,0x41,0x54,0x53,0x48,0x83,0xEC,0x10};
	static const uint8_t gfxP[12]  = {0x55,0x48,0x89,0xE5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54};
	static const uint8_t rbP[14]   = {0x55,0x48,0x89,0xE5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,0x50};
	static const uint8_t hwP[13]   = {0x55,0x48,0x89,0xE5,0x41,0x57,0x41,0x56,0x53,0x50,0x48,0x89,0xFB};
	static const uint8_t vmP[16]   = {0x55,0x48,0x89,0xE5,0xB8,0x40,0x0B,0x00,0x00,0x48,0x03,0x87,0x88,0x03,0x00,0x00};
	static const uint8_t cailP[14] = {0x55,0x48,0x89,0xE5,0x41,0x56,0x53,0x48,0x83,0xEC,0x60,0x48,0x89,0xFB};
	const struct { uint64_t off; const uint8_t *st; unsigned n; uint64_t contOff; void *stub; const char *what; } sites[] = {
		{0x5CA6,  statP, 15, 0x5CB5,  (void *)(uintptr_t)&rceStat,    "stat"},
		{0x5CF0,  hwhP,  15, 0x5CFF,  (void *)(uintptr_t)&rceHwh,     "hwh"},
		{0x5D44,  hwiP,  15, 0x5D53,  (void *)(uintptr_t)&rceHwi,     "hwi"},
		{0x62D2E, gfxP,  12, 0x62D3A, (void *)(uintptr_t)&rceGfxInit, "gfxinit"},
		{0x5E4BA, rbP,   14, 0x5E4C8, (void *)(uintptr_t)&rceRegBases, "regbases"},
		{0x6316E, hwP,   13, 0x6317B, (void *)(uintptr_t)&rceHwWark,  "hwwark"},
		{0x63154, vmP,   16, 0x63164, (void *)(uintptr_t)&rceSetVm,   "setvm"},
		{0x74480, cailP, 14, 0x7448E, (void *)(uintptr_t)&rceCail,    "cail"},
	};
	const char *bad = nullptr;
	uint64_t badOff = 0;
	for (unsigned i = 0; i < sizeof(sites) / sizeof(sites[0]) && !bad; i++) {
		const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)(x + sites[i].off);
		for (unsigned k = 0; k < sites[i].n; k++)
			if (t[k] != sites[i].st[k]) { bad = sites[i].what; badOff = sites[i].off; break; }
	}
	if (bad) { snprintf(dbg, dbgLen, "stock-%s@0x%llx", bad, (unsigned long long)badOff); return false; }

	gStatCont    = x + 0x5CB5ULL;
	gHwhCont     = x + 0x5CFFULL;
	gHwiCont     = x + 0x5D53ULL;
	gGfxInitCont = x + 0x62D3AULL;
	gRegBasesCont = x + 0x5E4C8ULL;
	gHwWarkCont   = x + 0x6317BULL;
	gSetVmCont    = x + 0x63164ULL;
	gCailCont     = x + 0x7448EULL;
	char one[96];
	char fail[128]; fail[0] = 0;
	bool ok = true;
	unsigned done = 0, total = 0;
	for (unsigned i = 0; i < sizeof(sites) / sizeof(sites[0]); i++) {
		total++;
		if (rcePatchJump(x + sites[i].off, sites[i].st, sites[i].n, sites[i].stub, one, sizeof(one)))
			done++;
		else {
			ok = false;
			if (!fail[0]) snprintf(fail, sizeof(fail), "%s:%s", sites[i].what, one);
		}
	}
	snprintf(dbg, dbgLen, "%u/%u%s%s", done, total, ok ? "" : " first=", ok ? "" : fail);
	return ok;
}

// ---------------------------------------------------------------------------
// Skip the ASIC hang-log register dump (2026-12-08, panic 18:08: WindowServer FB open ->
// controller powerUp -> finishAllStamps -> IOAccelFIFOChannel2::restart ->
// getHardwareDiagnosisReport -> GFX9Hardware::writeASICHangLogInfo -> writeRTASICHangLogRegisters
// reads a register that wedges MMIO -> TLB flush timeout). Diagnostics only: take the
// "not supported" exit (hw->0x298 false) and return the zeroed 0x2850 buffer.
//   X5000 0x64468 je 0x6465c (0F 84 EE 01 00 00) -> jmp 0x6465c (E9 EF 01 00 00 90)
// Escape: -rceHangLog.
static bool gHangLog;
static bool patchNoHangLog(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gHangLog) { snprintf(dbg, dbgLen, "off"); return true; }
	static const uint8_t stock[6] = { 0x0F, 0x84, 0xEE, 0x01, 0x00, 0x00 };
	static const uint8_t repl[6]  = { 0xE9, 0xEF, 0x01, 0x00, 0x00, 0x90 };
	return rcePatchBytes(collectionBase + kX5000Vmaddr + 0x64468ULL, stock, repl, sizeof(stock), dbg, dbgLen);
}

static bool patchAccelStartSurvive(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	static const uint8_t stock[8] = { 0x4C, 0x8B, 0xA3, 0xA0, 0x1E, 0x00, 0x00, 0xE8 };
	static const uint8_t repl[8]  = { 0x44, 0x89, 0xF8, 0xE9, 0x83, 0x00, 0x00, 0x00 };
	return rcePatchBytes(collectionBase + kX5000Vmaddr + 0x1486ULL, stock, repl, sizeof(stock), dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// Framebuffer controller powerUp null guard (2026-12-08, panic 08:32).
//
// AMDRadeonX6000_AmdRadeonController::powerUp dereferences this+0x7928 (the
// AmdPowerPlayHelper stored by createControllerServices at 0x54FB/0xA821/...) at
// 0x4D7D5 with no null check. When the accelerator start fails, the controller's
// stop path releases and NULLs that helper (0x4B1DD); a later IOFramebuffer::open
// from WindowServer then calls powerUp and panics with CR2=0 (build 7133db6b boot,
// Kernel-2026-12-08-083209.panic, RIP powerUp+0x161).
//
// Entry hook: replicate the 12-byte prologue and continue at 0x4D680. If the helper
// is NULL, return 0xE00002BC instead of dereferencing it, so the boot survives and
// the failure is visible in the log/NVRAM instead of a panic.
extern "C" uint64_t gFbPowerUpCont;
uint64_t gFbPowerUpCont;
extern "C" uint64_t rceFbPowerUpOrig(void *self);
__asm__(
	".text\n"
	".globl _rceFbPowerUpOrig\n"
	"_rceFbPowerUpOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %r13\n"
	"	pushq %r12\n"
	"	jmpq *_gFbPowerUpCont(%rip)\n");

extern "C" uint64_t rceFbPowerUp(void *self)
{
	if (self == nullptr) return 0xE00002BCULL;
	uint8_t *p = (uint8_t *)self;
	if (*(uint64_t *)(p + 0x7928) != 0) return rceFbPowerUpOrig(self);
	IOLog(RCE_TAG "fbpowerup: AmdPowerPlayHelper NULL (controller stopped)\n");
	putNvram("renoirlab-fbguard", "hit");
	return 0xE00002BCULL;
}

static bool patchFramebufferPowerUpGuard(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoFbGuard) { snprintf(dbg, dbgLen, "off"); return true; }
	static const uint8_t stock[12] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54
	};
	gFbPowerUpCont = collectionBase + kFbCollectionVmaddr + 0x4D680ULL;
	return rcePatchJump(collectionBase + kFbCollectionVmaddr + 0x4D674ULL, stock,
	                    sizeof(stock), (void *)(uintptr_t)&rceFbPowerUp, dbg, dbgLen);
}



// ---------------------------------------------------------------------------
// IH ring call counters (2026-12-09 09:05). Boots 08:05/08:13/08:57: CPU0 dies inside Apple's MSI
// handler (TLB flush timeout) at the HW IH_RB_RPTR read of getPending; boot 08:45: one real IV entry,
// RPTR never moved. Count the real calls instead of guessing. x6kfb ring vtable 0x2d2d38:
//   getPending 0x1e23b2 (rdi dev, rsi ring) -> re-reads HW WPTR (0x1124) and, with dev+0x79 bit4, RPTR (0x1123)
//   setRptr    0x1e20a4 (rdi dev, rsi ring, edx index) -> MMIO 0x1123 = index<<5 (dev+0x79 bit4 path)
// Prologues 55 48 89 E5 41 57 41 56 53 50 + "89 D3" (setRptr, 12 bytes) / "48 89 F3" (getPending, 13).
// Hooks only count (atomic, IRQ context): no locks, no logging. Off with -rceNoIhHook.
static bool gNoIhHook;
static volatile uint32_t gIhGp, gIhSr, gIhSrLast = 0xffffffff, gIhGpFirst, gIhSrFirst, gIhRp3c, gIhWp44, gIhWbOff;
// 09:15 FIX (boot 09:08, panic "gpstorm" t=12): getPending 287979 calls in ~0.4 s, Apple's ring said
// rptr=wptr=idx 2 (0x40) while HW WPTR was 0xa0 -> setRptr(0x40), RPTR_REARM re-fires forever. Cause: with
// ring+0xe4 bit1 Apple's getWptr (0x1e2446) reads the WPTR write-back copy *(ring+0x48) (= ring CPU base +
// size, 0x1d9d7f) but HW IH_RB_WPTR_ADDR holds 0x2ee6b000 != ring phys + size (0x31145000) -> stale copy.
// Clear bit1 so Apple's own MMIO path (0x1e2458: read 0x1124) is used. Off with -rceIhWb.
static bool gIhWbKeep;
static void *volatile gIhDev;   // x6kfb device object (rdi of getPending), for the client table dump
extern "C" uint64_t gIhGpCont, gIhSrCont, gIhEnCont;
uint64_t gIhGpCont, gIhSrCont, gIhEnCont;
extern "C" uint64_t rceIhEnableOrig(void *dev, void *ring);
extern "C" uint64_t rceIhEnable(void *dev, void *ring);
extern "C" uint64_t rceIhGpOrig(void *dev, void *ring);
extern "C" uint64_t rceIhSrOrig(void *dev, void *ring, uint32_t idx);
__asm__(
	".text\n"
	".globl _rceIhGpOrig\n_rceIhGpOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %rbx\n pushq %rax\n movq %rsi, %rbx\n"
	"	jmpq *_gIhGpCont(%rip)\n"
	".globl _rceIhSrOrig\n_rceIhSrOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %rbx\n pushq %rax\n movl %edx, %ebx\n"
	"	jmpq *_gIhSrCont(%rip)\n"
	".globl _rceIhEnableOrig\n_rceIhEnableOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gIhEnCont(%rip)\n");
static uint32_t nowT10(void) { return (uint32_t)(mach_absolute_time() / 100000000ULL); }
extern "C" uint64_t rceIhGp(void *dev, void *ring)
{
	if (__atomic_fetch_add(&gIhGp, 1, __ATOMIC_RELAXED) == 0) { gIhGpFirst = nowT10(); gIhDev = dev; }
	volatile uint8_t *fl = (volatile uint8_t *)ring + 0xe4;
	if (!gIhWbKeep && (*fl & 2)) {
		*fl = (uint8_t)(*fl & ~2u); gIhWbOff++;
		// v54: recordar el ring (atomico, sin duplicados, sin locks: contexto de IRQ)
		for (unsigned i = 0; i < 3; i++) {
			void *cur = __atomic_load_n(&gIhRingTab[i], __ATOMIC_RELAXED);
			if (cur == ring) break;
			void *nul = nullptr;
			if (!cur && __atomic_compare_exchange_n(&gIhRingTab[i], &nul, ring, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) break;
			if (!cur && nul == ring) break;
		}
	}
	uint64_t r = rceIhGpOrig(dev, ring);
	gIhRp3c = *(volatile uint32_t *)((uint8_t *)ring + 0x3c);
	gIhWp44 = *(volatile uint32_t *)((uint8_t *)ring + 0x44);
	return r;
}
extern "C" uint64_t rceIhSr(void *dev, void *ring, uint32_t idx)
{
	if (__atomic_fetch_add(&gIhSr, 1, __ATOMIC_RELAXED) == 0) gIhSrFirst = nowT10();
	gIhSrLast = idx;
	return rceIhSrOrig(dev, ring, idx);
}
// v54: hook de entrada del enable del IH (x6kfb 0x1e1bf4). Sin efecto si el ring no esta en la tabla
// (boot). Sin NVRAM/allocs/locks/IOLog.
extern "C" uint64_t rceIhEnable(void *dev, void *ring)
{
	bool re = false;
	if (!gNoWakeFix && !gIhWbKeep)
		for (unsigned i = 0; i < 3; i++)
			if (__atomic_load_n(&gIhRingTab[i], __ATOMIC_RELAXED) == ring) re = true;
	if (!re) return rceIhEnableOrig(dev, ring);
	volatile uint32_t *wr = gBar5;
	bool mm = wr && gBar5Len > 0x1A830;
	uint32_t top = gAgpTop, bot = gAgpBot;
	gSleeping = 0;                                   // el poll no puede cortarse al nacer
	gWakeEpoch = 1;                                  // v58: a partir de aqui se vigila GFXOFF antes de leer GC
	*(volatile uint8_t *)((uint8_t *)ring + 0xe4) |= 2;   // otra vez WPTR writeback
	if (mm && top) agpApply(wr, top, bot);
	if (mm) tareaInterrupciones(wr);
	uint64_t r = rceIhEnableOrig(dev, ring);
	if (mm && top) agpApply(wr, top, bot);
	if (mm) tareaInterrupciones(wr);
	__sync_fetch_and_add(&gIhReEn, 1);
	if (mm) {
		gIhEn[0] = wr[0x1120]; gIhEn[1] = wr[0x1125]; gIhEn[2] = wr[0x1126];
		gIhEn[3] = wr[0x1123]; gIhEn[4] = wr[0x1124];
	}
	gWakePoll = 1;
	return r;
}
static bool patchIhHooks(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoIhHook) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t fb = collectionBase + kFbCollectionVmaddr;
	static const uint8_t gpStock[13] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x53, 0x50, 0x48, 0x89, 0xF3 };
	static const uint8_t srStock[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x53, 0x50, 0x89, 0xD3 };
	char d1[64], d2[64];
	gIhGpCont = fb + 0x1e23b2ULL + 13;
	gIhSrCont = fb + 0x1e20a4ULL + 12;
	bool a = rcePatchJump(fb + 0x1e23b2ULL, gpStock, sizeof(gpStock), (void *)(uintptr_t)&rceIhGp, d1, sizeof(d1));
	bool b = a && rcePatchJump(fb + 0x1e20a4ULL, srStock, sizeof(srStock), (void *)(uintptr_t)&rceIhSr, d2, sizeof(d2));
	// v54: el hook del enable es independiente: su fallo no toca el resultado de gp/sr.
	static const uint8_t enStock[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54 };
	char d3[64];
	bool c = false;
	if (!gNoWakeFix) {
		gIhEnCont = fb + 0x1e1bf4ULL + 12;
		c = rcePatchJump(fb + 0x1e1bf4ULL, enStock, sizeof(enStock), (void *)(uintptr_t)&rceIhEnable, d3, sizeof(d3));
	}
	snprintf(dbg, dbgLen, "gp=%s sr=%s en=%s", a ? "ok" : d1, b ? "ok" : (a ? d2 : "skip"),
	         gNoWakeFix ? "off" : (c ? "ok" : d3));
	return a && b;
}

// v56: fuentes de interrupcion tras despertar. AMDGraphicsAccelerator::setInterruptState (X5000 0x5678)
// es donde acaban enable/disableTimestampInterrupt (refcount en HWChannel+0x98) y todo lo que arma una
// fuente en el IOFramebuffer. Hook de entrada: tabla fija de 32 handles (atomica, sin locks/allocs/IOLog)
// con ultimo state/retorno, enables/disables antes (0) y despues (1) del primer despertar. Comportamiento
// identico al original. Tambien contadores en AMDHardware::enableInterrupts 0x736a2 / disableInterrupts
// 0x7370c (flag +0x319). Solo se instalan sin -rceNoWakeFix.
static uint64_t uptimeSeconds(void);
static void *volatile gSiH[32];
static volatile uint32_t gSiState[32], gSiRet[32], gSiT[32], gSiGood[32], gSiLost;
static volatile uint32_t gSiEn[2][32], gSiDis[2][32];
static void *volatile gAccelSelf;
static void *volatile gHwSelf;
static volatile uint32_t gHwEnCalls, gHwEnPost, gHwEnT, gHwDisCalls, gHwDisPost, gHwDisT;
extern "C" uint64_t gSiCont, gHwEnCont, gHwDisCont;
uint64_t gSiCont, gHwEnCont, gHwDisCont;
extern "C" uint32_t rceSetIntOrig(void *self, void *handle, uint32_t state);
extern "C" uint32_t rceSetInt(void *self, void *handle, uint32_t state);
extern "C" uint64_t rceHwEnOrig(void *self);
extern "C" uint64_t rceHwDisOrig(void *self);
extern "C" void rceHwEn(void *self);
extern "C" void rceHwDis(void *self);
__asm__(
	".text\n"
	".globl _rceSetIntOrig\n_rceSetIntOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r12\n pushq %rbx\n movq %rdi, %rbx\n"
	"	jmpq *_gSiCont(%rip)\n"
	".globl _rceHwEnOrig\n_rceHwEnOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r14\n pushq %rbx\n testb $1, 0x319(%rdi)\n"
	"	jmpq *_gHwEnCont(%rip)\n"
	// disableInterrupts: el je original (rel8) salta a un retq; se reproduce con un retq local.
	".globl _rceHwDisOrig\n_rceHwDisOrig:\n"
	"	testb $1, 0x319(%rdi)\n"
	"	je 1f\n"
	"	pushq %rbp\n movq %rsp, %rbp\n"
	"	jmpq *_gHwDisCont(%rip)\n"
	"1:	retq\n");
static int siSlot(void *h)
{
	for (int i = 0; i < 32; i++) {
		void *c = __atomic_load_n(&gSiH[i], __ATOMIC_RELAXED);
		if (c == h) return i;
		if (!c) {
			void *nul = nullptr;
			if (__atomic_compare_exchange_n(&gSiH[i], &nul, h, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return i;
			if (nul == h) return i;
		}
	}
	return -1;
}
extern "C" uint32_t rceSetInt(void *self, void *handle, uint32_t state)
{
	gAccelSelf = self;
	uint32_t r = rceSetIntOrig(self, handle, state);
	int i = siSlot(handle);
	if (i < 0) { __atomic_fetch_add(&gSiLost, 1, __ATOMIC_RELAXED); return r; }
	unsigned ph = gWakeSeq ? 1 : 0;
	__atomic_fetch_add(state ? &gSiEn[ph][i] : &gSiDis[ph][i], 1, __ATOMIC_RELAXED);
	gSiState[i] = state; gSiRet[i] = r; gSiT[i] = (uint32_t)uptimeSeconds();
	return r;
}
extern "C" void rceHwEn(void *self)
{
	gHwSelf = self;
	__atomic_fetch_add(&gHwEnCalls, 1, __ATOMIC_RELAXED);
	if (gWakeSeq) __atomic_fetch_add(&gHwEnPost, 1, __ATOMIC_RELAXED);
	gHwEnT = (uint32_t)uptimeSeconds();
	rceHwEnOrig(self);
}
extern "C" void rceHwDis(void *self)
{
	gHwSelf = self;
	__atomic_fetch_add(&gHwDisCalls, 1, __ATOMIC_RELAXED);
	if (gWakeSeq) __atomic_fetch_add(&gHwDisPost, 1, __ATOMIC_RELAXED);
	gHwDisT = (uint32_t)uptimeSeconds();
	rceHwDisOrig(self);
}
// Cada gancho se verifica e instala por separado: el fallo de uno no afecta a los demas.
static bool patchIrqHooks(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoWakeFix) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t siStock[14] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x53, 0x48, 0x89, 0xFB };
	static const uint8_t enStock[14] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x56, 0x53, 0xF6, 0x87, 0x19, 0x03, 0x00, 0x00, 0x01 };
	static const uint8_t diStock[13] = { 0xF6, 0x87, 0x19, 0x03, 0x00, 0x00, 0x01, 0x74, 0x50, 0x55, 0x48, 0x89, 0xE5 };
	char d1[48], d2[48], d3[48];
	gSiCont = x + 0x5678ULL + 14;
	gHwEnCont = x + 0x736a2ULL + 14;
	gHwDisCont = x + 0x7370cULL + 13;
	bool a = rcePatchJump(x + 0x5678ULL, siStock, sizeof(siStock), (void *)(uintptr_t)&rceSetInt, d1, sizeof(d1));
	bool b = rcePatchJump(x + 0x736a2ULL, enStock, sizeof(enStock), (void *)(uintptr_t)&rceHwEn, d2, sizeof(d2));
	bool c = rcePatchJump(x + 0x7370cULL, diStock, sizeof(diStock), (void *)(uintptr_t)&rceHwDis, d3, sizeof(d3));
	snprintf(dbg, dbgLen, "si=%s en=%s di=%s", a ? "ok" : d1, b ? "ok" : d2, c ? "ok" : d3);
	return a && b && c;
}

// v60: SOLO MEDIDA del camino aviso -> planificador (X5000, KDK). Ningun gancho cambia argumentos ni retorno.
//   AMDHWChannel::timeStampInterruptCallback 0x4d34e: ch+0x80 ultimo enviado, +0x84 ultimo leido, +0xe0 indice
//   AMDSWScheduler::timestampUpdated 0x5b36a (sched, idx, sello en memoria, &ultimo leido): IRQ o revision
//   AMDSWScheduler::advance() 0x5b826: suelta trabajos al hardware (cola diferida)
// Contexto de IRQ: solo atomicos. Apagada por defecto desde v62; se activa con -rceTsProbe.
static bool gNoTsProbe = true;
struct TsCnt { uint32_t cb, same, stale, irqG, totG, miss, coh; };
static volatile TsCnt gTs[32];
static void *volatile gTsCh[32];
static void *volatile gTsSched;
static volatile uint32_t gTsAdv, gTsLatMaxUs, gTsHeld, gTsSmp;
static volatile uint64_t gTsSig;
extern "C" uint64_t gTsCbCont, gTsUpCont, gTsAdvCont;
uint64_t gTsCbCont, gTsUpCont, gTsAdvCont;
extern "C" void rceTsCbOrig(void *ch, void *a2, void *a3);
extern "C" void rceTsCb(void *ch, void *a2, void *a3);
extern "C" void rceTsUpOrig(void *sched, uint64_t idx, const volatile uint32_t *mem, uint32_t *out);
extern "C" void rceTsUp(void *sched, uint64_t idx, const volatile uint32_t *mem, uint32_t *out);
extern "C" void rceTsAdvOrig(void *sched);
extern "C" void rceTsAdv(void *sched);
__asm__(
	".text\n"
	".globl _rceTsCbOrig\n_rceTsCbOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r12\n pushq %rbx\n movl 0x80(%rdi), %eax\n"
	"	jmpq *_gTsCbCont(%rip)\n"
	".globl _rceTsUpOrig\n_rceTsUpOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gTsUpCont(%rip)\n"
	".globl _rceTsAdvOrig\n_rceTsAdvOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r14\n pushq %rbx\n movq %rdi, %rbx\n movq 0x48(%rdi), %rdi\n"
	"	jmpq *_gTsAdvCont(%rip)\n");
extern "C" void rceTsCb(void *ch, void *a2, void *a3)
{
	volatile uint8_t *c = (volatile uint8_t *)ch;
	uint64_t i = *(volatile uint64_t *)(c + 0xe0);
	uint32_t sent = *(volatile uint32_t *)(c + 0x80), was = *(volatile uint32_t *)(c + 0x84);
	rceTsCbOrig(ch, a2, a3);
	if (i >= 32) return;
	gTsCh[i] = ch;
	__atomic_fetch_add(&gTs[i].cb, 1, __ATOMIC_RELAXED);
	if (sent == was) { __atomic_fetch_add(&gTs[i].same, 1, __ATOMIC_RELAXED); return; }
	uint32_t now = *(volatile uint32_t *)(c + 0x84);
	if (now == was) __atomic_fetch_add(&gTs[i].stale, 1, __ATOMIC_RELAXED);
	else __atomic_fetch_add(&gTs[i].irqG, now - was, __ATOMIC_RELAXED);
}
extern "C" void rceTsUp(void *sched, uint64_t idx, const volatile uint32_t *mem, uint32_t *out)
{
	gTsSched = sched;
	uint32_t was = *(volatile uint32_t *)out;
	uint64_t z = 0;
	__atomic_compare_exchange_n(&gTsSig, &z, mach_absolute_time(), false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
	rceTsUpOrig(sched, idx, mem, out);
	uint32_t now = *(volatile uint32_t *)out;
	if (idx < 32 && now != was) __atomic_fetch_add(&gTs[idx].totG, now - was, __ATOMIC_RELAXED);
}
extern "C" void rceTsAdv(void *sched)
{
	uint64_t t = __atomic_exchange_n(&gTsSig, 0ULL, __ATOMIC_RELAXED);
	if (t) {
		uint64_t ns = 0;
		absolutetime_to_nanoseconds(mach_absolute_time() - t, &ns);
		uint32_t us = ns / 1000 > 0xffffffffULL ? 0xffffffffu : (uint32_t)(ns / 1000);
		if (us > gTsLatMaxUs) gTsLatMaxUs = us;
	}
	__atomic_fetch_add(&gTsAdv, 1, __ATOMIC_RELAXED);
	rceTsAdvOrig(sched);
}
static bool patchTsHooks(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoTsProbe) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t cbStock[17] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x53, 0x8B, 0x87, 0x80, 0x00, 0x00, 0x00 };
	static const uint8_t upStock[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54 };
	static const uint8_t adStock[14] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x56, 0x53, 0x48, 0x89, 0xFB, 0x48, 0x8B, 0x7F, 0x48 };
	char d1[48], d2[48], d3[48];
	gTsCbCont = x + 0x4d34eULL + 17;
	gTsUpCont = x + 0x5b36aULL + 12;
	gTsAdvCont = x + 0x5b826ULL + 14;
	bool a = rcePatchJump(x + 0x4d34eULL, cbStock, sizeof(cbStock), (void *)(uintptr_t)&rceTsCb, d1, sizeof(d1));
	bool b = rcePatchJump(x + 0x5b36aULL, upStock, sizeof(upStock), (void *)(uintptr_t)&rceTsUp, d2, sizeof(d2));
	bool c = rcePatchJump(x + 0x5b826ULL, adStock, sizeof(adStock), (void *)(uintptr_t)&rceTsAdv, d3, sizeof(d3));
	snprintf(dbg, dbgLen, "cb=%s up=%s ad=%s", a ? "ok" : d1, b ? "ok" : d2, c ? "ok" : d3);
	return a && b && c;
}

// ---------------------------------------------------------------------------
// ASIC-info alignment with the public family/revision values (ficha 0008).
//
// Family 142 (FAMILY_RV) and enumerated revision 0x91 (RENOIR_A0) make the DAL
// pick DCN 2.1 (dal_asic_id.h:167,188,206; dc_resource.c:155-160).
//
// The controller uses AmdAsicInfoNavi10, whose vtable maps populateDeviceInfo to
// AMDRadeonX6000_AmdAsicInfoNavi::populateDeviceInfo (0x17F58; vtable+0x1E8) and
// getEnumeratedRevisionNumber to Navi10's override (0x2174E; vtable+0x220):
//   - 0x17F73: movl $0x8F,0x60(%rbx)  -> family 0x8F; patch to 0x8E (142 = Linux FAMILY_RV).
//   - 0x17F83: andl $0xF,%eax         -> revNo = (strap0>>24)&0xf; patch to 0. NO SOURCE (ficha 0008).
//   - 0x21752: movl $1,%eax           -> enumerated revision 1; patch to 0x91 (145, RENOIR_A0).
// Linux: external_rev_id = rev_id + 0x91 (soc15.c:1128-1134). The patch is fail-closed:
// each stock sequence is verified first, and the boot continues unpatched on a miss.
static bool patchAsicInfoRenoir(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoAsic) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t fb = collectionBase + kFbCollectionVmaddr;

	static const uint8_t famStock[7] = { 0xC7, 0x43, 0x60, 0x8F, 0x00, 0x00, 0x00 };
	static const uint8_t famRepl[7]  = { 0xC7, 0x43, 0x60, 0x8E, 0x00, 0x00, 0x00 };
	if (!rcePatchBytes(fb + 0x17F73ULL, famStock, famRepl, sizeof(famStock), dbg, dbgLen))
		return false;

	static const uint8_t revStock[3] = { 0x83, 0xE0, 0x0F };
	static const uint8_t revRepl[3]  = { 0x83, 0xE0, 0x00 };
	if (!rcePatchBytes(fb + 0x17F83ULL, revStock, revRepl, sizeof(revStock), dbg, dbgLen))
		return false;

	static const uint8_t emuStock[5] = { 0xB8, 0x01, 0x00, 0x00, 0x00 };
	static const uint8_t emuRepl[5]  = { 0xB8, 0x91, 0x00, 0x00, 0x00 };
	return rcePatchBytes(fb + 0x21752ULL, emuStock, emuRepl, sizeof(emuStock), dbg, dbgLen);
}

// ---------------------------------------------------------------------------
// Accelerator phase probe (2026-12-08, boot 12:24).
//
// Boot 12:24 reached TTL::initialize OK, engines allocate/initialize OK and
// "CWSR is enabled", but then the accelerator unregistered (start returned false)
// before any powerUp/start HW-engine phase ran, and nothing named the failing step.
// These probe hooks log entry/exit of the candidates around the accelerator start:
//   accel start            0x0DC2  (cont 0x0DCE)  IOGraphicsAccelerator2 -> start
//   hardware init          0x71EDE (cont 0x71EEA) calls allocate+initializeHWEngines
//   hardware powerUp       0x73346 (cont 0x73353) calls powerUpHWEngines/startHWEngines
//   AMDRTHardware::initializeTtl 0x5DA6C (cont 0x5DA78)
//   accel stop             0x1FB6  (cont 0x1FC2)  called on the failure path
//   accel configureDevice  0x2DE4  (cont 0x2DF0)
//   accel powerUpHW        0x42B8  (cont 0x42C4)
// Each hook replicates the exact prologue and continues at the original address;
// entry, exit and low 32 bits of the return value go to NVRAM renoirlab-acc.
// ---------------------------------------------------------------------------
static char   gAccLog[4096];
static size_t gAccLogLen;
static volatile int gAccDirty;

static uint64_t uptimeSeconds(void);
static void accMark(const char *what)
{
	// Si el buffer se llena, descartar la primera mitad para conservar las marcas recientes
	// (antes se llenaba a los ~11 s y se perdía justo el tramo del cuelgue).
	if (gAccLogLen + 96 >= sizeof(gAccLog)) {
		size_t drop = gAccLogLen / 2;
		memmove(gAccLog, gAccLog + drop, gAccLogLen - drop);
		gAccLogLen -= drop;
	}
	if (gAccLogLen < sizeof(gAccLog) - 1) {
		int n = snprintf(gAccLog + gAccLogLen, sizeof(gAccLog) - gAccLogLen, "[t=%llus]%s;",
		                 (unsigned long long)uptimeSeconds(), what);
		if (n > 0) gAccLogLen = (size_t)n + gAccLogLen < sizeof(gAccLog) ? gAccLogLen + (size_t)n : sizeof(gAccLog) - 1;
	}
	gAccDirty = 1;
	IOLog(RCE_TAG "acc [t=%llus] %s\n", (unsigned long long)uptimeSeconds(), what);
}

// ---------------------------------------------------------------------------
// GL/VM probe log (2026-12-10 15:25; ver re/GL-HANG-FINDINGS.md). Los hooks de
// mapVA/unmapVA/getPTEValue escriben aca. El flusher lo publica en NVRAM
// renoirlab-gl y el dump programado lo saca como glp=[...].
// ---------------------------------------------------------------------------
static bool gGlProbe;
static bool gVmidProbe;   // -rceVmidProbe: hook assignVMID (OPT-IN; ver boot 16:05 sin acelerador)
// -rceMapMemProbe: hook del dispatch de AMDHWHandler::mapMemory (OPT-IN desde 2026-12-10 18:2x:
// el build v7 que lo traia por defecto murio en el bring-up grafico antes de publicar NVRAM;
//).
static bool gMapMemProbe;
static char   gGlLog[6144];
static size_t gGlLogLen;
static volatile int gGlDirty;
static uint64_t gGlT0;
static char   gGlProbeInfo[96];   // "probe:ok"/"probe:FAIL ..." (no lo pisa la compactacion)
static volatile unsigned gGlMapAll, gGlMapHits, gGlUnmapAll, gGlUnmapHits, gGlPteAll, gGlPteHits;
static volatile unsigned gGlVmidHits;
static volatile unsigned gGlVmidAcc;   // ficha 0012: llamadas a assignVMID registradas en acc (8 + vmid==12)
static volatile unsigned gGlVmidGetN;  // ficha 0013: llamadas a getAssignedVMID (todas; se registran 8 + vmid==12)
static volatile unsigned gGlPteLvl0;
static volatile unsigned gGlUpdPteHits, gGlUpdPteGate0, gGlDmaHits;
static volatile unsigned gGlUpdN, gGlUpdGate0N;   // v38: contadores sin tope para diagnostico
static volatile unsigned gGlMapMemHits;
static volatile unsigned gGlPidMaps, gGlPidUnmaps;   // mapeos/desmapeos de procesos != WindowServer/kernel
static volatile unsigned gGlRemapAll, gGlCommitAll;  // remapMappings / commitIntoGPUPageTable (v10)
// Instalacion DIFERIDA del hook de mapMemory (v9): se parchea a uptime >= 60 s, despues del
// bring-up grafico. En v7 se parcheaba a t=11 s (en pleno start) y ese boot murio sin panic.
static uint64_t gGlMapMemTarget;
static volatile int gGlMapMemPending;
static void glTryInstallMapMem(void);
// v13b: el fix del commit diferido solo se "arma" a uptime >= 60 s (lo prende accFlushThread). Asi
// no puede tocar ningun mapeo del arranque / WindowServer temprano; para gltest2 (~77 s) ya esta.
static volatile int gGlFixArmed;
static bool gRetryCommits;          // v28: re-commits de maps ajenos (default OFF: panickearon)
static bool gGlPrepare;             // v32: prepare del map base antes del commit (opt-in -rceGlPrepare)
static bool gNoFlusher;             // v34: aislar el flusher (escape -rceNoFlusher; el prepare no depende de el)
static volatile int gGlPrepDone;     // v33: prepare diferido ya ejecutado
	static uint64_t gGlPrepMaps[8]; static volatile unsigned gGlPrepMapN;
static uint64_t gGlRingSeen[64]; static volatile unsigned gGlRingN;   // v40: maps del ring ya preparados
	static volatile unsigned gGlPrepCommitN, gGlPrepCommitG0, gGlPrepCommitG1;
static volatile unsigned gGlGcmN;   // v42: perfil de commits buenos (gate=1) para comparar
static volatile int gGlProbe2Done;         // v14: sonda de addToChannel / X6000 mapMemory
static volatile int gGlP2AcOk, gGlP2MxOk;  // v15: estado de instalacion de la sonda
static char gGlP2MxDbg[64];
static int gGlAcPid[16]; static unsigned gGlAcCnt[16]; static volatile unsigned gGlAcN;
static int gGlMxPid[16]; static unsigned gGlMxCnt[16]; static volatile unsigned gGlMxN;
static void glTryInstallLastProbe(void);   // v14
// v17: fix del mapa "shadow/token" del task GL (VA base 0x400000000). Log propio en NVRAM
// renoirlab-gl7 (corto, no compite con el flooding de las otras variables).
static char gMvInfo[240] = "init";   // v23: resumen corto del fix (renoirlab-mv)
extern "C" volatile int gMvDirty;


// =====================================================================================
// BLOQUE RECUPERADO (2026-12-11 09:55). Reconstruido desde recovery/snapshots y la copia
// del 9-dic. Contiene: loggers, tablas de pagina, MV/pin, trampolines rceAc*, mailbox SMU,
// hooks de fase del acelerador, stubs GL/PTE y el flusher. No editar sin backup.
// =====================================================================================
extern "C" volatile int gMvDirty = 0;
static char   gGlSkLog[760];
static size_t gGlSkLen;
static volatile int gGlSkDirty;
static void skMark(const char *s)
{
	if (gGlSkLen + 96 >= sizeof(gGlSkLog)) {
		size_t drop = gGlSkLen / 3;
		memmove(gGlSkLog, gGlSkLog + drop, gGlSkLen - drop);
		gGlSkLen -= drop;
	}
	if (gGlSkLen < sizeof(gGlSkLog) - 1) {
		int n = snprintf(gGlSkLog + gGlSkLen, sizeof(gGlSkLog) - gGlSkLen, "%s;", s);
		if (n > 0) gGlSkLen = (size_t)n + gGlSkLen < sizeof(gGlSkLog) ? gGlSkLen + (size_t)n : sizeof(gGlSkLog) - 1;
	}
	gGlSkDirty = 1;
}
static char   gGlCmLog[1200];
static size_t gGlCmLen;
static volatile int gGlCmDirty;
static void cmMark(const char *s)
{
	if (gGlCmLen + 80 >= sizeof(gGlCmLog)) {
		size_t drop = gGlCmLen / 3;
		memmove(gGlCmLog, gGlCmLog + drop, gGlCmLen - drop);
		gGlCmLen -= drop;
	}
	if (gGlCmLen < sizeof(gGlCmLog) - 1) {
		int n = snprintf(gGlCmLog + gGlCmLen, sizeof(gGlCmLog) - gGlCmLen, "%s;", s);
		if (n > 0) gGlCmLen = (size_t)n + gGlCmLen < sizeof(gGlCmLog) ? gGlCmLen + (size_t)n : sizeof(gGlCmLog) - 1;
	}
	gGlCmDirty = 1;
}
static bool cmFirstPid(int pid)
{
	static int seen[24];
	static unsigned n;
	for (unsigned i = 0; i < n; i++)
		if (seen[i] == pid) return false;
	if (n < 24) seen[n++] = pid;
	return true;
}
static unsigned p2Get(int pid, int isMx)
{
	for (unsigned i = 0; i < 16; i++) {
		if (isMx) { if (i < gGlMxN && gGlMxPid[i] == pid) return gGlMxCnt[i]; }
		else if (i < gGlAcN && gGlAcPid[i] == pid) return gGlAcCnt[i];
	}
	return 0;
}

static uint64_t gRceCollBase;      // base de la kernel collection
static uint64_t gI2SearchMap;      // IOAccelTask::searchMapForGPUVirtualAddress
#define MV_MAX 1024
#define MV_MASK (MV_MAX - 1)
extern "C" {
uint64_t gMvMap[MV_MAX];
uint64_t gMvTask[MV_MAX];
uint64_t gMvVa[MV_MAX];
volatile uint64_t gMvN;
volatile unsigned gInitHookState;
}
static volatile unsigned gMv2Commits, gMvHookState, gAlHookState;
static uint64_t gMvPinMap[8], gMvPinTask[8], gMvPinVa[8];
static volatile uint64_t gMvPinT[8];
static volatile int gMvPinPid[8];
static volatile unsigned gMvPinN;
static void mvPin(uint64_t map, uint64_t task, uint64_t va)
{
	if (!map || va < 0x400000000ULL || va >= 0x400020000ULL) return;
	for (unsigned i = 0; i < gMvPinN; i++)
		if (gMvPinMap[i] == map) return;
	unsigned i;
	if (gMvPinN < 8) {
		i = gMvPinN++;
	} else {
		// v36: el array se llenaba con los maps de la primera app y descartaba los del
		// proceso que despues falla (p.ej. gltest2). Reemplazar el pin mas viejo.
		i = 0;
		for (unsigned k = 1; k < 8; k++)
			if (gMvPinT[k] < gMvPinT[i]) i = k;
	}
	gMvPinMap[i] = map; gMvPinTask[i] = task; gMvPinVa[i] = va;
	gMvPinT[i] = mach_absolute_time();
	gMvPinPid[i] = proc_selfpid();
	char b[170];
	snprintf(b, sizeof(b), "PIN p=%d m=%llx t=%llx va=%llx n=%u", proc_selfpid(),
	         (unsigned long long)map, (unsigned long long)task,
	         (unsigned long long)va, gMvPinN);
	skMark(b);
}
#define GL_AL_MAX 32
static uint64_t gAlMap[GL_AL_MAX];
static uint64_t gAlTask[GL_AL_MAX];
static volatile unsigned gAlN;
static void mvBuild(void);   // definido mas abajo (resumen mv)
extern "C" uint64_t gDispNwAddr;
uint64_t gDispNwAddr;    // x + AMDGFX9Display::nw
extern "C" uint64_t gDceDispVtbl;
uint64_t gDceDispVtbl;   // x + __ZTV28AMDRadeonX5000_AMDDCEDisplay
extern "C" uint64_t gAcStartCont, gAcHwInitCont, gAcHwPwrCont, gAcTtlCont,
                    gAcStopCont, gAcCfgDevCont, gAcPwrHwCont, gAcDispAllocCont,
                    gAcDispInitCont, gAcMaskCont, gAcHwInfoCont, gAcAlignCont;
uint64_t gAcStartCont, gAcHwInitCont, gAcHwPwrCont, gAcTtlCont,
         gAcStopCont, gAcCfgDevCont, gAcPwrHwCont, gAcDispAllocCont,
         gAcDispInitCont, gAcMaskCont, gAcHwInfoCont, gAcAlignCont;
 // Ultimo mapeo/desmapeo por pagina de 4 KB en la base del VA del task (0x400000000..+0x10000).
 // Tabla fija: inmune al flooding de WindowServer (que mapea/desmapea su pagina cada frame).
 static volatile uint64_t gGlPageVa[16];
 static volatile int      gGlPagePid[16];
 static volatile unsigned gGlPageState[16];   // 1 = mapeada, 2 = desmapeada
 static volatile uint64_t gGlPageMs[16];
 static volatile uint64_t gGlPageSz[16];
 static void glPageNote(uint64_t va, uint64_t size, int pid, unsigned state)
 {
 	if (!size) return;
 	uint64_t end = va + size;
 	for (unsigned i = 0; i < 16; i++) {
 		uint64_t page = 0x400000000ULL + ((uint64_t)i << 12);
 		if (page < va || page >= end) continue;
 		gGlPageVa[i] = page;
 		gGlPagePid[i] = pid;
 		gGlPageState[i] = state;
 		gGlPageSz[i] = size;
 		gGlPageMs[i] = gGlT0 ? (mach_absolute_time() - gGlT0) / 1000000ULL : 0;
 		gGlDirty = 1;
 	}
 }
 static void glMark(const char *what)
 {
 	if (!gGlT0) gGlT0 = mach_absolute_time();
 	uint64_t ms = (mach_absolute_time() - gGlT0) / 1000000ULL;
 	if (gGlLogLen + 128 >= sizeof(gGlLog)) {
 		size_t drop = gGlLogLen / 3;
 		memmove(gGlLog, gGlLog + drop, gGlLogLen - drop);
 		gGlLogLen -= drop;
 	}
 	if (gGlLogLen < sizeof(gGlLog) - 1) {
 		int n = snprintf(gGlLog + gGlLogLen, sizeof(gGlLog) - gGlLogLen, "[%llums]%s;",
 		                 (unsigned long long)ms, what);
 		if (n > 0) gGlLogLen = (size_t)n + gGlLogLen < sizeof(gGlLog) ? gGlLogLen + (size_t)n : sizeof(gGlLog) - 1;
 	}
 	gGlDirty = 1;
 	IOLog(RCE_TAG "gl [%llums] %s\n", (unsigned long long)ms, what);
 }
// =====================================================================================
// v43 (re/static/DECISION.md §5/§6): hook de ENTRADA de AMDAccelMemoryMap::prepare
// (X5000 0x3A622, slot +0x138 del vtable del map). Solo pone [map+0x10] |= 0x400
// ("PTE dirty") para el map que Apple esta por preparar EN EL PROCESO DEL CLIENTE y deja
// que el camino natural (base IOAccelMemoryMap::prepare -> update_pte ->
// updateGPUPageTable -> mapVA(...|0x80)) instale la PTE dentro de la ventana
// begin/endVMPTUpdate del lote. El hook NUNCA llama a mapVA/commit/prepare ni a nada
// virtual: un RMW de 32 bits en +0x10 sobre un map validado + lecturas.
// Si el prepare no consumio el bit, el hook lo apaga (no deja un "dirty" rancio).
// =====================================================================================
static bool gMapDirty;             // -rceMapDirty: instala el hook (v43)
static bool gMapDirty201;          // -rceMapDirty201: incluye WindowServer (pid 201)
static bool gMapDirtyPte;          // -rceMapDirtyPte: reservado para getVMPTE (A4-2; no se usa)
static bool gMapDirtyRef;          // -rceMapDirtyRef: refresco v42 blindado (default OFF)
static uint64_t gMdMapVt;          // address point del vtable de AMDAccelMemoryMap
uint64_t gMpPrepCont;              // continuacion del trampolin (x + 0x3A62F); lo lee el asm
static volatile int gMdInstalled;  // 1 instalado, -1 fallo, 0 apagado
static volatile int gMdNeedBanner; // el proximo publish emite MPV
static char gMdInstallDbg[80] = "off";
static volatile unsigned gRceSeq;  // secuencia global: orden prepare <-> mapVA <-> commit
#define MD_MAP_MAX 16
static uint64_t gMdMap[MD_MAP_MAX];
static volatile uint64_t gMdMapT[MD_MAP_MAX];
static unsigned gMdMapSets[MD_MAP_MAX];
static unsigned gMdMapLog[MD_MAP_MAX];
static volatile unsigned gMdMapN;
static volatile unsigned gMdHits, gMdSets, gMdPre, gMdInst, gMdNoInst, gMdObs;
static volatile unsigned gMdSkipPid, gMdSkipRw, gMdSkipVa, gMdSkipVt, gMdSkipGate, gMdSkipCap, gMdSkipHb;
static volatile unsigned gMdTgtHookSkip;   // v47: veces que el hook no piso la ficha del ancla
// v48 (D3 §3): cupos y contadores del hook-bit (default ON). hbs = sets ejecutados, hbt = throttle
// de 20 ms por map, hbc = cupo (4096/map o 20000/boot), hbi = instalados (Δ[map+0x110] en el post).
static volatile unsigned gMdHbs, gMdHbi, gMdHbT, gMdHbC;
// v44 (repair t8, hallazgos F1/F4): la instrumentacion del hook publica en variables PROPIAS.
//   renoirlab-md  : MPV + MP (marcas) + MPC (resumen)      -> se recorta por cola
//   renoirlab-mpd : MPD (post: set/inst/mv/ud/b0/b1/fx/v0/v1) -> se recorta por cola
//   renoirlab-mpt : copia STICKY de MP/MPD del map que CUBRE 0x400001000 (el del fence) y que
//                   NUNCA se recorta (F4: el publish no puede perder la evidencia de P3/P4)
// renoirlab-prep queda entero para glPrepareThread (PRW/PRQ/PRT/PRF/PRC/PRS/PSN), que es lo que
// corre en el rollback nivel 2 (-rceGlPrepare sin -rceMapDirty): v43 la pisaba.
static char gMdLog[1200];       // MP
static char gMdPLog[1200];      // MPD
// F4: tabla sticky POR (pid,map) del fence y de los maps del barrido (hasta 8, el mas viejo se
// reemplaza). v48 (D3 §4): 8 fichas = hasta 8 pines por cliente.
// No es un log de texto: se formatea al publicar, asi no se "llena" ni pierde la linea del cliente que
// falla (que aparece tarde, despues de otros clientes GL con la misma VA base).
// v48 (D3 §4): 8 fichas = hasta 8 pines por cliente (el barrido puede forzar varios maps por pid).
#define MD_TGT_MAX 8
struct MdTgt {
	int used; int pid;
	uint64_t map, va, sz, m18c, b0, b1, fx, t;
	uint32_t m10, v0, v1;
	unsigned pre, set, inst, mv, ud;
	// v45 (D2): campos del camino forzado (ancla por submit)
	unsigned rs, n, r, dm110, w, c0;
	uint64_t pte; unsigned npte;
	// v47 (repair t16 / R4-F1/F4/F5): la ficha es por (pid,map) y sabe quien la lleno.
	// src: 0 = observacion del hook de prepare, 1 = forzado del ancla (process_ResourceList).
	// anchor_done impide que mdTgtPost() (set=0 del hook read-only) pise set/inst/mv/ud del ancla.
	int src; int anchor_done;
	// v49d (D4 §3): ctx del task al forzar (para que la sonda getVMPTE llegue a las fichas del
	// barrido/L1b, que no tienen slot en gMdRsTgt) + VA de control y su npte. Al FINAL del struct
	// para no mover los offsets de los campos existentes (el diff de mecanismo queda vacio).
	uint64_t ctx, vactl; unsigned nptec;
};
static MdTgt gMdTgt[MD_TGT_MAX];
static size_t gMdLogLen, gMdPLogLen;
// v49d (D4 §3): contadores de la sonda getVMPTE y VA de control. El kext NO guarda un "ultimo CM
// por pid" estructurado (solo la linea de texto CM p= en renoirlab-gl5), asi que el control es la VA
// FIJA 0x400003000 (anotado en D4 §3) leida en el MISMO ctx que la ficha.
static volatile unsigned gMdPteN, gMdPte0, gMdPteCtl, gMdPteErr;
static volatile uint64_t gMdPteCtlVa;
static volatile unsigned gMdPteCtlLast;
// v49d (D4 §2): acumulador de snapshots de pins. Se arma en MEMORIA desde rceMdRs (rt0) y desde
// mdRsSweep (1/s por pid, <=4/boot) y lo publica mdPinPublish SOLO desde accFlushThread: el hook
// nunca escribe NVRAM (regla de v45 §5).
#define MD_PIN_MAX 4
static char gPinLog[2048];
static size_t gPinLogLen;
static volatile int gMdPinDirty;
static volatile unsigned gMdPinN;
static struct { int used; int pid; uint64_t t; } gPinLast[MD_PIN_MAX];
static volatile int gMdDirty, gMdPDirty, gMdTDirty;

// =====================================================================================
// v45 (re/static/DECISION-v45.md, D2): ancla POR SUBMIT en AMDGFX9GLContext::process_ResourceList
// (X5000 0x3FF76, cont 0x3FF82). En el proceso del cliente, antes de BatchPrepare y de
// submitBuffer, FUERA de la ventana beginVMPTUpdate: busca el map cuyo rango cubre 0x400001000
// (el del fence), le pone el bit 0x400 y llama al prepare ORIGINAL (rceMpPrepOrig, sin pasar por
// el hook de entrada) hasta que el camino natural instale la PTE (wiring -> update_pte ->
// updateGPUPageTable -> mapVA|0x80). NUNCA llama mapVA/commitIntoGPUPageTable/prepare-por-entry
// ni escribe NVRAM dentro del hook: solo acumula en memoria y accFlushThread publica.
// =====================================================================================
static bool gMapDirtyNoRS;          // -rceMapDirtyNoRS: master sin ancla (control de P1/P2)
static bool gMapDirtyHookBit;       // -rceMapDirtyHookBit: el hook de prepare vuelve a marcar 0x400
static bool gMapDirtyCross;         // -rceMapDirtyCross: admite el map que cruza 0x400020000 (R4-F2)
static bool gMapDirtySweep;         // -rceMapDirtyNoSweep: apaga el barrido por pins (D3 §2); default ON
uint64_t gMdRsCont;                 // continuacion del trampolin (x + 0x3FF82); lo lee el asm
static volatile int gMdRsInstalled; // 1 instalado, -1 fallo, 0 apagado
static char gMdRsDbg[80] = "off";
// contadores del ancla (MPC)
static volatile unsigned gMdRsN, gMdRsT, gMdRsT0, gMdRsQ, gMdRsF, gMdRsR2, gMdRsI, gMdRsNP;
static volatile unsigned gMdRsD, gMdRsP, gMdRsDup, gMdRsNoPid;
static volatile unsigned gMdRsQvt, gMdRsQg, gMdRsQw, gMdRsQva, gMdRsQm18, gMdRsQx;
static volatile unsigned gMdRsBusy;
// cache pid -> (task, map) del fence, revalidada por submit
// v48 (D3 §4): 8 (hasta 8 pines por cliente).
#define MD_RS_MAX 8
struct MdRsTgt {
	int used; int pid;
	uint64_t task, map, t, last, ctx, va, sz;
	unsigned n, forced;
};
static MdRsTgt gMdRsTgt[MD_RS_MAX];
// v48 (D3 §2): contadores del barrido. No se mezclan con rf/ri/rn del ancla: P4 (fence) se sigue
// leyendo con rf/ri y L1 con swf/swi.
static volatile unsigned gMdRsSw, gMdRsSwF, gMdRsSwI, gMdRsSwP, gMdRsSwC, gMdRsSwQ;
// v48b (D3 §2.bis): barridos L1b invocados sin map de fence (task sacado de los pins).
static volatile unsigned gMdRsSwN;
// v48 (D3 §2): throttle de 20 ms por map del barrido con tabla LRU de 8 ({map, t, n}); map==0 = libre.
#define MD_SW_MAX 8
static struct { uint64_t map; uint64_t t; unsigned n; } gMdSw[MD_SW_MAX];
static void mdRsPteProbe(void);      // definida con el resto de v45; la llama accFlushThread

// v47 (R4-F1): la clave es (pid, map), no pid: el ancla y el hook del MISMO map comparten ficha (el
// ancla manda, ver anchor_done) y dos maps distintos del mismo pid tienen fichas separadas.
// v47 (R4-F4): al estrenar/reutilizar un slot se limpia TODO (incluidos ctx/va/sz/last y los campos
// del ancla), para que la sonda getVMPTE no lea el ctx de un map anterior.
static void mdTgtReset(int i, int pid, uint64_t map, int src)
{
	gMdTgt[i].used = 1;
	gMdTgt[i].pid = pid;
	gMdTgt[i].map = map;
	gMdTgt[i].src = src;
	gMdTgt[i].anchor_done = 0;
	gMdTgt[i].va = 0; gMdTgt[i].sz = 0; gMdTgt[i].m18c = 0;
	gMdTgt[i].b0 = 0; gMdTgt[i].b1 = 0; gMdTgt[i].fx = 0;
	gMdTgt[i].m10 = 0; gMdTgt[i].v0 = 0; gMdTgt[i].v1 = 0;
	gMdTgt[i].pre = 0; gMdTgt[i].set = 0; gMdTgt[i].inst = 0;
	gMdTgt[i].mv = 0; gMdTgt[i].ud = 0;
	gMdTgt[i].rs = 0; gMdTgt[i].n = 0; gMdTgt[i].r = 0;
	gMdTgt[i].dm110 = 0; gMdTgt[i].w = 0; gMdTgt[i].c0 = 0;
	gMdTgt[i].pte = 0; gMdTgt[i].npte = 0;
	gMdTgt[i].ctx = 0; gMdTgt[i].vactl = 0; gMdTgt[i].nptec = 0;
	gMdTgt[i].t = 0;
}
// Busqueda SOLO-lectura (no crea ni resetea): la usa la sonda getVMPTE (R4-F5).
static int mdTgtFind(int pid, uint64_t map)
{
	for (int i = 0; i < MD_TGT_MAX; i++)
		if (gMdTgt[i].used && gMdTgt[i].pid == pid && gMdTgt[i].map == map) return i;
	return -1;
}
// Devuelve el slot sticky de (pid, map); crea o reutiliza (LRU) limpiando la ficha entera.
static int mdTgtSlot(int pid, uint64_t map)
{
	int i = mdTgtFind(pid, map);
	if (i >= 0) return i;
	for (i = 0; i < MD_TGT_MAX; i++)
		if (!gMdTgt[i].used) { mdTgtReset(i, pid, map, 0); return i; }
	int lru = 0;
	for (i = 1; i < MD_TGT_MAX; i++)
		if (gMdTgt[i].t < gMdTgt[lru].t) lru = i;
	mdTgtReset(lru, pid, map, 0);
	return lru;
}
static void mdTgtMark(int slot, int pre)
{
	if (slot < 0 || slot >= MD_TGT_MAX) return;
	gMdTgt[slot].t = mach_absolute_time();
	gMdTgt[slot].pre = pre ? 1u : 0u;
	gMdTDirty = 1;
}
// v47 (R4-F1): si la ficha la lleno el ANCLA, la observacion del hook NO la toca: P3/P4/P5 leen
// set/inst/dm110/mv/ud del forzado y un prepare natural no puede borrarlos.
static void mdTgtPost(int slot, unsigned set, unsigned inst, unsigned mv, unsigned ud,
                      uint64_t b0, uint64_t b1, uint64_t fx, unsigned v0, unsigned v1,
                      unsigned dm110)
{
	if (slot < 0 || slot >= MD_TGT_MAX) return;
	if (gMdTgt[slot].anchor_done) { gMdTgtHookSkip++; return; }
	gMdTgt[slot].set = set;
	gMdTgt[slot].inst = inst; gMdTgt[slot].mv = mv; gMdTgt[slot].ud = ud;
	gMdTgt[slot].dm110 = dm110;      // v48 (D3 §3): la ficha del hook tambien muestra Δm110
	gMdTgt[slot].b0 = b0; gMdTgt[slot].b1 = b1; gMdTgt[slot].fx = fx;
	gMdTgt[slot].v0 = v0; gMdTgt[slot].v1 = v1;
	gMdTgt[slot].t = mach_absolute_time();
	gMdTDirty = 1;
}

// trim=1: rota por cola (se conserva lo ultimo); trim=0: append-only y se corta al llenarse.
static void mdAppend(char *buf, size_t cap, size_t *len, const char *s, int trim)
{
	if (trim && *len + 96 >= cap) {
		size_t drop = *len / 3;
		memmove(buf, buf + drop, *len - drop);
		*len -= drop;
	}
	if (*len < cap - 1) {
		int n = snprintf(buf + *len, cap - *len, "%s;", s);
		if (n > 0) *len = (size_t)n + *len < cap ? *len + (size_t)n : cap - 1;
	}
}
static void mdMark(const char *s)  { mdAppend(gMdLog, sizeof(gMdLog), &gMdLogLen, s, 1); gMdDirty = 1; }
static void mdMarkP(const char *s) { mdAppend(gMdPLog, sizeof(gMdPLog), &gMdPLogLen, s, 1); gMdPDirty = 1; }

// Publica MP/MPD/MPC en sus variables. Se llama SOLO desde accFlushThread (una escritura de NVRAM
// dentro del hook de prepare puede deadlockear el submit) y SOLO si el hook esta pedido (F1: sin
// -rceMapDirty no se escribe nada). En P1 (gMapDirty=1 con el hook NO instalado) MPV/MPC salen
// igual: el MPC repite on=/inst= en cada ciclo (F2), asi el estado no se pierde por rotacion.
static void mdPublish(void)
{
	if (!gMapDirty) return;
	{
		char out[1400];                    // v48: MPC crece con sw*/hb* (D3 §4); v49d suma pte*
		size_t o = 0;
		out[0] = 0;
		if (gMdNeedBanner) {
			gMdNeedBanner = 0;
			uint64_t c = 0;
			if (gMpPrepCont && gRceCollBase) c = gMpPrepCont - (gRceCollBase + kX5000Vmaddr);
			uint64_t rc = 0;
			if (gMdRsCont && gRceCollBase) rc = gMdRsCont - (gRceCollBase + kX5000Vmaddr);
			int bn = snprintf(out, sizeof(out),
			                  "MPV on=%d inst=%s rs_inst=%s pte=%d ref=%d hookbit=%d thr=%d cont=%llx rscont=%llx",
			                  gMapDirty ? 1 : 0, gMdInstallDbg, gMdRsDbg,
			                  gMapDirtyPte ? 1 : 0, gMapDirtyRef ? 1 : 0,
			                  gMapDirtyHookBit ? 1 : 0, gGlPrepare ? 1 : 0,
			                  (unsigned long long)c, (unsigned long long)rc);
			if (bn > 0) o = ((size_t)bn < sizeof(out) - 1) ? (size_t)bn : sizeof(out) - 1;
		}
		{
			const char *p = gMdLog;
			size_t n = gMdLogLen;
			if (n > 360) { p = gMdLog + (n - 360); n = 360; }
			if (n && o + n + 1 < sizeof(out)) { memcpy(out + o, p, n); o += n; }
		}
		{
			// MPC: `on=`/`inst=` = estado de instalacion (persistente, F2); `ins=` = prepares que
			// consumieron el bit (renombrado desde `inst=` para no colisionar con inst=%s).
			char mpc[840];
			int mn = snprintf(mpc, sizeof(mpc),
			                  "MPC on=%d inst=%s h=%u s=%u pre=%u ins=%u noinst=%u ob=%u spid=%u srw=%u sva=%u svt=%u sgt=%u cap=%u hb=%u rs=%u rt=%u rt0=%u rq=%u rf=%u r2=%u ri=%u rn=%u rd=%u rp=%u rnopid=%u rdup=%u rqv=%u rqg=%u rqw=%u rqva=%u rqx=%u rqm=%u hskip=%u sw=%u swf=%u swi=%u swp=%u swc=%u swq=%u swn=%u hbs=%u hbi=%u hbt=%u hbc=%u pten=%u pte0=%u ptec=%u pteerr=%u vactl=%llx nptec=%u",
			                  gMapDirty ? 1 : 0, gMdInstallDbg,
			                  gMdHits, gMdSets, gMdPre, gMdInst, gMdNoInst, gMdObs,
			                  gMdSkipPid, gMdSkipRw, gMdSkipVa, gMdSkipVt, gMdSkipGate, gMdSkipCap,
			                  gMapDirtyHookBit ? 1u : 0u,
			                  gMdRsN, gMdRsT, gMdRsT0, gMdRsQ, gMdRsF, gMdRsR2, gMdRsI, gMdRsNP, gMdRsD, gMdRsP,
			                  gMdRsNoPid, gMdRsDup, gMdRsQvt, gMdRsQg, gMdRsQw, gMdRsQva, gMdRsQx, gMdRsQm18,
			                  gMdTgtHookSkip,
			                  gMdRsSw, gMdRsSwF, gMdRsSwI, gMdRsSwP, gMdRsSwC, gMdRsSwQ, gMdRsSwN,
			                  gMdHbs, gMdHbi, gMdHbT, gMdHbC,
			                  gMdPteN, gMdPte0, gMdPteCtl, gMdPteErr,
			                  (unsigned long long)gMdPteCtlVa, gMdPteCtlLast);
			if (mn > 0) {
				size_t cn = (size_t)mn;
				if (o && o + 1 < sizeof(out)) out[o++] = ';';
				if (cn > sizeof(out) - 1 - o) cn = sizeof(out) - 1 - o;
				memcpy(out + o, mpc, cn);
				o += cn;
			}
		}
		out[o] = 0;
		if (o) putNvramRaw("renoirlab-md", out);
	}
	{
		char out[760];
		const char *p = gMdPLog;
		size_t n = gMdPLogLen;
		if (n > 700) { p = gMdPLog + (n - 700); n = 700; }
		if (n) {
			memcpy(out, p, n);
			out[n] = 0;
			putNvramRaw("renoirlab-mpd", out);
		}
	}
	{
		// F4: sticky POR PID del map del fence, formateado desde la tabla (nunca se "llena": cada pid
		// conserva su ultima ficha MP+MPD). Es la evidencia de P3/P4.
		char out[2048];                    // v48 (D3 §4): hasta 8 fichas MPT entran en la variable
		size_t o = 0;
		out[0] = 0;
		for (int i = 0; i < MD_TGT_MAX; i++) {
			if (!gMdTgt[i].used) continue;
			char pte[64];
			pte[0] = 0;
			if (gMapDirtyPte)
				snprintf(pte, sizeof(pte), " pte=%llx npte=%u vactl=%llx nptec=%u",
				         (unsigned long long)gMdTgt[i].pte, gMdTgt[i].npte,
				         (unsigned long long)gMdTgt[i].vactl, gMdTgt[i].nptec);
			int n = snprintf(out + o, sizeof(out) - o,
			                 "%sMPT src=%d p=%d m=%llx va=%llx sz=%llx rs=%u n=%u r=%u pre=%u m10=%llx m18c=%llx set=%u inst=%u mv=%u ud=%u dm110=%u w=%u c0=%u b0=%llx b1=%llx fx=%llx v0=%u v1=%u%s",
			                 o ? ";" : "", gMdTgt[i].src, gMdTgt[i].pid,
			                 (unsigned long long)gMdTgt[i].map, (unsigned long long)gMdTgt[i].va,
			                 (unsigned long long)gMdTgt[i].sz,
			                 gMdTgt[i].rs, gMdTgt[i].n, gMdTgt[i].r, gMdTgt[i].pre,
			                 (unsigned long long)gMdTgt[i].m10, (unsigned long long)gMdTgt[i].m18c,
			                 gMdTgt[i].set, gMdTgt[i].inst, gMdTgt[i].mv, gMdTgt[i].ud,
			                 gMdTgt[i].dm110, gMdTgt[i].w, gMdTgt[i].c0,
			                 (unsigned long long)gMdTgt[i].b0, (unsigned long long)gMdTgt[i].b1,
			                 (unsigned long long)gMdTgt[i].fx, gMdTgt[i].v0, gMdTgt[i].v1, pte);
			if (n <= 0 || (size_t)n >= sizeof(out) - o) break;
			o += (size_t)n;
		}
		if (o) putNvramRaw("renoirlab-mpt", out);
	}
}

extern "C" uint64_t rceAcStartOrig(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcHwInitOrig(void *a, void *b, void *c, void *d, void *e, void *f);
 extern "C" uint64_t rceAcHwPwrOrig(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcTtlOrig(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcStopOrig(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcCfgDevOrig(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcPwrHwOrig(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcDispAllocOrig(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcDispInitOrig(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcMaskOrig(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcHwInfoOrig(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcAlignOrig(void *a, void *b, void *c, void *d);
 // Silent-failure gates of AMDGraphicsAccelerator::start (see the project log).
 // flags +0x1e88 (0x08 configureDevice, 0x40 FB peer linked, 0x02 started),
 // +0x1f40 FB peer link, +0xdc8 must be 0, +0x1a38 hardware object.
 static void accGates(const char *tag, void *self)
 {
 	char b[96];
 	if (!self) { snprintf(b, sizeof(b), "%s:null", tag); accMark(b); return; }
 	const volatile uint8_t *o = (const volatile uint8_t *)self;
 	snprintf(b, sizeof(b), "%s:f=%x peer=%d dc8=%x hw=%d", tag,
 	         (unsigned)o[0x1e88],
 	         *(const volatile uint64_t *)(o + 0x1f40) != 0,
 	         (unsigned)*(const volatile uint32_t *)(o + 0xdc8),
 	         *(const volatile uint64_t *)(o + 0x1a38) != 0);
 	accMark(b);
 }
 
 // How far AMDGraphicsAccelerator::start got (fields filled in order, read at stop-in):
 //   +0x1f10 set after createAccelChannels | +0x1a70 hw->0xb50 object | +0x19f8 IOMallocAligned
 //   +0x1fa8 IOMallocType | +0x1fe0 IOLockAlloc (just before the hw->0x298 gate).
 // Also the collection-relative addresses of hw->vtbl[0x298] and peer->vtbl[0x6b8], so the
 // two deciding functions can be read statically. Memory reads only, no calls.
 static void accStopDetail(void *self)
 {
 	char b[160];
 	if (!self) return;
 	const volatile uint8_t *o = (const volatile uint8_t *)self;
 #define RD64(off) (*(const volatile uint64_t *)(o + (off)))
 	uint64_t hw = RD64(0x1a38), peer = RD64(0x1f40);
 	uint64_t f298 = 0, f6b8 = 0;
 	if (hw)   { uint64_t vt = *(const volatile uint64_t *)(uintptr_t)hw;   if (vt) f298 = *(const volatile uint64_t *)(uintptr_t)(vt + 0x298); }
 	if (peer) { uint64_t vt = *(const volatile uint64_t *)(uintptr_t)peer; if (vt) f6b8 = *(const volatile uint64_t *)(uintptr_t)(vt + 0x6b8); }
 	snprintf(b, sizeof(b), "p:1f10=%d 1a70=%d 19f8=%d 1fa8=%d 1fe0=%d f298=%llx f6b8=%llx",
 	         RD64(0x1f10) != 0, RD64(0x1a70) != 0, RD64(0x19f8) != 0, RD64(0x1fa8) != 0, RD64(0x1fe0) != 0,
 	         (unsigned long long)(f298 ? f298 - gHwBase : 0), (unsigned long long)(f6b8 ? f6b8 - gHwBase : 0));
 #undef RD64
 	accMark(b);
 }
 
 extern "C" uint64_t rceAcStart(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcHwInit(void *a, void *b, void *c, void *d, void *e, void *f);
 extern "C" uint64_t rceAcHwPwr(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcTtl(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcStop(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcCfgDev(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcPwrHw(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcDispAlloc(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcDispInit(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcMask(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcHwInfo(void *a, void *b, void *c, void *d);
 extern "C" uint64_t rceAcAlign(void *a, void *b, void *c, void *d);

__asm__(
 	".text\n"
 	".globl _rceAcStartOrig\n_rceAcStartOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
 	"	jmpq *_gAcStartCont(%rip)\n"
 	".globl _rceAcHwInitOrig\n_rceAcHwInitOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
 	"	jmpq *_gAcHwInitCont(%rip)\n"
 	".globl _rceAcHwPwrOrig\n_rceAcHwPwrOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %rbx\n pushq %rax\n"
 	"	movq %rdi, %rbx\n"
 	"	jmpq *_gAcHwPwrCont(%rip)\n"
 	".globl _rceAcTtlOrig\n_rceAcTtlOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
 	"	jmpq *_gAcTtlCont(%rip)\n"
 	".globl _rceAcStopOrig\n_rceAcStopOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
 	"	jmpq *_gAcStopCont(%rip)\n"
 	".globl _rceAcCfgDevOrig\n_rceAcCfgDevOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
 	"	jmpq *_gAcCfgDevCont(%rip)\n"
 	".globl _rceAcPwrHwOrig\n_rceAcPwrHwOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
 	"	jmpq *_gAcPwrHwCont(%rip)\n"
 	".globl _rceAcDispAllocOrig\n_rceAcDispAllocOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n pushq %rbx\n pushq %rax\n"
 	"	movl $0xcc8, %edi\n movq _gDispNwAddr(%rip), %rax\n callq *%rax\n"
 	"	jmpq *_gAcDispAllocCont(%rip)\n"
 	".globl _rceAcDispInitOrig\n_rceAcDispInitOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r14\n pushq %rbx\n movq %rdi, %rbx\n"
 	"	movq _gDceDispVtbl(%rip), %rax\n callq *0x208(%rax)\n"
 	"	jmpq *_gAcDispInitCont(%rip)\n"
 	".globl _rceAcMaskOrig\n_rceAcMaskOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n movl $0x1010101, 0x2d4(%rdi)\n"
 	"	jmpq *_gAcMaskCont(%rip)\n"
 	".globl _rceAcHwInfoOrig\n_rceAcHwInfoOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r14\n pushq %rbx\n subq $0xe0, %rsp\n"
 	"	jmpq *_gAcHwInfoCont(%rip)\n"
 	".globl _rceAcAlignOrig\n_rceAcAlignOrig:\n"
 	"	pushq %rbp\n movq %rsp, %rbp\n pushq %rbx\n pushq %rax\n movq %rdi, %rbx\n movq (%rdi), %rax\n"
 	"	jmpq *_gAcAlignCont(%rip)\n");
// Patch gate (2026-12-08, boot 18:19: accelerator start ran between the dccaps and nouvd
// patches -> configureDevice failed, no acceleration). Start waits until hwLibsPatchThread
// has applied every X5000/HWLibs patch (max 15 s).
static volatile bool gAccPatchesDone;
// v65 (carrera de arranque): base de la coleccion publicada en cuanto se conoce, para que la
// compuerta de probe() pueda esperar; gPatchThreadExit evita esperar cuando el hilo se rinde sin
// base (no habria parches que esperar).  Escape de la compuerta: -rceNoProbeGate.
static volatile uint64_t gCollBase;
static volatile bool     gPatchThreadExit;
static char gBaseSrc[48] = "none";
static bool gNoProbeGate;
// v65: que sitios criticos quedaron efectivamente parcheados (bit1 hwlibs tabla, bit2 readAtomBios,
// bit4 memcfg, bit8 tabla ATOM). La relectura post-carga solo juzga los que estan en el mask.
static volatile unsigned gPatchMask;
// v65: la compuerta espera una sola vez por boot (si no, cada pasada de matching sumaria hasta 6 s).
static volatile bool gProbeGateUsed;
// v67: cuanto espero la compuerta (0 si no llego a entrar; se publica en renoirlab-race).
static volatile unsigned gProbeGateMs;
 // SDMA power-up for the APU (2026-12-08 18:45; boot 18:36 exp: SDMA0 ignored MMIO WPTR and
 // doorbell-off WPTR, STATUS unchanged since before start). Hardware docs (amdgpu):
 // smu_v12_0_ppsmc.h "PPSMC_MSG_PowerUpSdma 0xE", "PowerDownSdma 0xD // SDMA is power gated by
 // default"; sdma_v4_0_hw_init sends PowerUpSdma on APUs before sdma_v4_0_start. Apple's
 // Vega10 (dGPU) path never does. Mailbox (smu_v12_0_init_msg_ctl, mp_12_0_0_offset.h):
 // msg C2PMSG_66 0x282, arg C2PMSG_82 0x292, resp C2PMSG_90 0x29a, MP1 base 0x16000 (dwords).
 // Protocol: wait resp != 0, resp = 0, arg = 0, msg = id, poll resp (1 = OK).
 // 18:55: OPT-IN (-rceSdmaPwr). Boot 18:44: SDMA ran its VMPT IB (CONST_FILL 0 of 4 MB blocks at
 // MC 0xf4_1b6f3000..) and userland froze before +45 s -> suspected MMHUB FB mapping wrong on the APU
 // (fills landing in system RAM). Keep off until the hub registers are checked.
  static bool gNoSdmaPwr;
  static IOLock *gSmuLock;   // 10:50: mailbox shared by rceAcStart, the watch thread and the SDMA reset hook
  static IOLock *gInvTlbLock;   // ficha 0018: lock compartido del engine 17 (0016/0018), creado en kern_start
 static uint32_t smuSendMsgUnlocked(volatile uint32_t *r, uint32_t msg, uint32_t arg, uint32_t *pre);
 static uint32_t smuSendMsg(volatile uint32_t *r, uint32_t msg, uint32_t arg, uint32_t *pre)
 {
 	if (gSmuLock) IOLockLock(gSmuLock);
 	uint32_t v = smuSendMsgUnlocked(r, msg, arg, pre);
	if (gSmuLock) IOLockUnlock(gSmuLock);
	return v;
}
static uint32_t smuSendMsgUnlocked(volatile uint32_t *r, uint32_t msg, uint32_t arg, uint32_t *pre)
{
	const uint32_t MSG = 0x16000 + 0x282, ARG = 0x16000 + 0x292, RESP = 0x16000 + 0x29a;
	unsigned i;
	for (i = 0; i < 1000 && r[RESP] == 0; i++) IODelay(100);
	*pre = r[RESP];
	r[RESP] = 0;
	r[ARG] = arg;
	r[MSG] = msg;
	uint32_t resp = 0;
	for (i = 0; i < 20000 && (resp = r[RESP]) == 0; i++) IODelay(100);
	return resp;
}
static void sdmaRepower(volatile uint32_t *resp)
{
	volatile uint32_t *r = gBar5;
	if (!r || gNoSdmaPwr) { *resp = 0xbad; return; }
	uint32_t pre = 0;
	*resp = smuSendMsg(r, 0xE, 0, &pre);
}
static void sdmaPowerUp(void)
{
	char m[80];
	if (gNoSdmaPwr) { accMark("sdmapwr:off"); return; }
	IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, findIgpu());
	IOMemoryMap *map = pci ? pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress5) : nullptr;
	if (!map || map->getLength() < (0x16000 + 0x2a0) * 4) { accMark("sdmapwr:nomap"); if (map) map->release(); return; }
	volatile uint32_t *r = (volatile uint32_t *)(uintptr_t)map->getVirtualAddress();
	uint32_t pre = 0, ver = 0, vpre = 0;
	uint32_t vr = smuSendMsg(r, 0x2, 0, &vpre);        // GetSmuVersion: proves the mailbox
	ver = r[0x16000 + 0x292];
	uint32_t resp = smuSendMsg(r, 0xE, 0, &pre);       // PowerUpSdma
	snprintf(m, sizeof(m), "sdmapwr:v=%x/%x/%x up=%x/%x st=%x", vpre, vr, ver, pre, resp, r[0x1285]);
	accMark(m);
	map->release();
}
// v58: energia del SMU 12 al despertar. Constantes (Linux amdgpu, MIT): mensajes PPSMC de smu_v12_0_ppsmc.h
// (PowerUpGfx 0x6 l.39, DisableGfxOff 0x8 l.41, GetGfxclkFrequency 0x2A l.75, GetFclkFrequency 0x2B l.76,
// GetMinGfxclkFrequency 0x2C l.77, GetMaxGfxclkFrequency 0x2D l.78, SetHardMinGfxClk 0x31 l.82). Estado GFXOFF:
// mmSMUIO_GFX_MISC_CNTL 0xc8 (smuio_12_0_0_offset.h l.24) sobre SMUIO_BASE seg0 0x16800 (renoir_ip_offset.h l.1157)
// = 0x168C8; smu_v12_0_get_gfxoff_status (smu_v12_0.c l.108-119) usa PWR_GFXOFF_STATUS: 0=GFXOFF, 1=saliendo,
// 2=encendido, 3=entrando (l.103-106); la mascara/shift (bits 1-2) NO estan en los ficheros publicos descargados
// (viven en smuio_12_0_0_sh_mask.h). DisallowGfxOff espera estado==2 hasta 500 ms (smu_v12_0.c l.132-139).
// Unidades de reloj: Get/SetHardMin en MHz (renoir_ppt.c l.505-520 imprime "Mhz"; l.438/978 pasan MHz a SetHardMinGfxClk).
#define PM_MSG_DISABLEGFXOFF  0x8
#define PM_MSG_GETGFXCLK      0x2A
#define PM_MSG_GETFCLK        0x2B
#define PM_MSG_GETMINGFXCLK   0x2C
#define PM_MSG_GETMAXGFXCLK   0x2D
#define PM_MSG_SETHARDMINGFX  0x31
#define PM_GFXOFF_REG         (0x16800 + 0xC8)
static inline uint32_t gfxoffStatus(volatile uint32_t *r) { return (r[PM_GFXOFF_REG] >> 1) & 3u; }
// Consulta al SMU con el MISMO lock que smuSendMsg; el argumento de respuesta se lee DENTRO del lock y cada
// espera esta acotada a 100 ms. Devuelve la respuesta (1 = OK, 0 = sin respuesta).
static uint32_t smuQuery(volatile uint32_t *r, uint32_t msg, uint32_t param, uint32_t *arg)
{
	const uint32_t MSG = 0x16000 + 0x282, ARG = 0x16000 + 0x292, RESP = 0x16000 + 0x29a;
	uint32_t resp = 0;
	if (gSmuLock) IOLockLock(gSmuLock);
	unsigned i;
	for (i = 0; i < 1000 && r[RESP] == 0; i++) IODelay(100);
	if (r[RESP] != 0) {
		r[RESP] = 0;
		r[ARG] = param;
		r[MSG] = msg;
		for (i = 0; i < 1000 && (resp = r[RESP]) == 0; i++) IODelay(100);
		if (resp && arg) *arg = r[ARG];
	}
	if (gSmuLock) IOLockUnlock(gSmuLock);
	return resp;
}
// Estado de la prueba de energia (publicado solo por hilos).
struct PmBoot { uint32_t st[4], gfxMin, gfxMax, fclkMin, fclkMax, fwMin, fwMax, rs[4], ok, to; };
static PmBoot gPm;
static volatile uint32_t gPmHookResp, gPmHookSt0, gPmHookSt1, gPmHookMs, gPmHookDone;
static volatile uint32_t gPmClkSent, gPmClkVal, gPmClkResp, gPmClkNote;
// DisableGfxOff + espera de estado==2 (<=500 ms, IODelay corto). Devuelve el estado final.
static uint32_t pmDisableGfxOff(volatile uint32_t *r, uint32_t *resp, uint32_t *st0, uint32_t *ms)
{
	uint64_t t0 = mach_absolute_time();
	uint32_t arg = 0;
	*st0 = gfxoffStatus(r);
	*resp = smuQuery(r, PM_MSG_DISABLEGFXOFF, 0, &arg);
	uint32_t st = gfxoffStatus(r);
	for (unsigned i = 0; i < 2500 && st != 2; i++) { IODelay(200); st = gfxoffStatus(r); }
	*ms = (uint32_t)((mach_absolute_time() - t0) / 1000000ULL);
	return st;
}
extern "C" uint64_t rceAcStart(void *a, void *a1, void *a2, void *a3)
{
	gAccelObj = a;
	unsigned waited = 0;
	while (!gAccPatchesDone && waited < 15000) { IOSleep(10); waited += 10; }
	gAcStartGo = true;
	if (waited) { char w[48]; snprintf(w, sizeof(w), "start-wait:%u%s", waited, gAccPatchesDone ? "" : "!"); accMark(w); }
	static bool pwrDone; if (!pwrDone) { pwrDone = true; sdmaPowerUp(); }
	accMark("start-in");
	uint64_t r = rceAcStartOrig(a, a1, a2, a3);
	char b[48];
	snprintf(b, sizeof(b), "start-out:%x", (unsigned)(r & 0xffffffffULL));
	accMark(b);
	accGates("g-end", a);
	return r;
}
extern "C" uint64_t rceAcHwInit(void *a, void *a1, void *a2, void *a3, void *a4, void *a5)
{
	accMark("hwinit-in");
	uint64_t r = rceAcHwInitOrig(a, a1, a2, a3, a4, a5);
	char b[48];
	snprintf(b, sizeof(b), "hwinit-out:%x", (unsigned)(r & 0xffffffffULL));
	accMark(b);
	return r;
}
extern "C" uint64_t rceAcHwPwr(void *a, void *a1, void *a2, void *a3)
{
	accMark("hwpwr-in");
	uint64_t r = rceAcHwPwrOrig(a, a1, a2, a3);
	char b[48];
	snprintf(b, sizeof(b), "hwpwr-out:%x", (unsigned)(r & 0xffffffffULL));
	accMark(b);
	return r;
}
extern "C" uint64_t rceAcTtl(void *a, void *a1, void *a2, void *a3)
{
	accMark("ttl-in");
	uint64_t r = rceAcTtlOrig(a, a1, a2, a3);
	char b[48];
	snprintf(b, sizeof(b), "ttl-out:%x", (unsigned)(r & 0xffffffffULL));
	accMark(b);
	return r;
}
extern "C" uint64_t rceAcStop(void *a, void *a1, void *a2, void *a3)
{
	accMark("stop-in");
	accGates("g-stop", a);
	accStopDetail(a);
	uint64_t r = rceAcStopOrig(a, a1, a2, a3);
	char b[48];
	snprintf(b, sizeof(b), "stop-out:%x", (unsigned)(r & 0xffffffffULL));
	accMark(b);
	return r;
}
extern "C" uint64_t rceAcCfgDev(void *a, void *a1, void *a2, void *a3)
{
	accMark("cfgdev-in");
	uint64_t r = rceAcCfgDevOrig(a, a1, a2, a3);
	char b[48];
	snprintf(b, sizeof(b), "cfgdev-out:%x", (unsigned)(r & 0xffffffffULL));
	accMark(b);
	accGates("g-cfg", a);
	return r;
}
extern "C" uint64_t rceAcPwrHw(void *a, void *a1, void *a2, void *a3)
{
	accMark("pwrHW-in");
	uint64_t r = rceAcPwrHwOrig(a, a1, a2, a3);
	char b[48];
	snprintf(b, sizeof(b), "pwrHW-out:%x", (unsigned)(r & 0xffffffffULL));
	accMark(b);
	return r;
}
extern "C" uint64_t rceAcDispAlloc(void *a, void *a1, void *a2, void *a3)
{
	accMark("dispalloc-in");
	uint64_t r = rceAcDispAllocOrig(a, a1, a2, a3);
	char b[48];
	snprintf(b, sizeof(b), "dispalloc-out:%llx", (unsigned long long)(r & 0xffffffffULL));
	accMark(b);
	return r;
}
 extern "C" uint64_t rceAcDispInit(void *a, void *a1, void *a2, void *a3)
{
	accMark("dispinit-in");
	uint64_t r = rceAcDispInitOrig(a, a1, a2, a3);
	char b[48];
	snprintf(b, sizeof(b), "dispinit-out:%x", (unsigned)(r & 0xffffffffULL));
	accMark(b);
	return r;
}
extern "C" uint64_t rceAcMask(void *a, void *a1, void *a2, void *a3)
{
	accMark("mask-in");
	uint64_t r = rceAcMaskOrig(a, a1, a2, a3);
	accMark("mask-out");
	return r;
}
extern "C" uint64_t rceAcHwInfo(void *a, void *a1, void *a2, void *a3)
{
	accMark("hwinfo-in");
	uint64_t r = rceAcHwInfoOrig(a, a1, a2, a3);
	accMark("hwinfo-out");
	return r;
}
extern "C" uint64_t rceAcAlign(void *a, void *a1, void *a2, void *a3)
{
	accMark("align-in");
	uint64_t r = rceAcAlignOrig(a, a1, a2, a3);
	char b[48];
	snprintf(b, sizeof(b), "align-out:%x", (unsigned)(r & 0xffffffffULL));
	accMark(b);
	return r;
}
 static bool patchAccelPhaseProbe(uint64_t collectionBase, char *dbg, size_t dbgLen)
 {
 	if (!gAccProbe || gNoAccProbe) { snprintf(dbg, dbgLen, "off"); return true; }
 	const uint64_t x = collectionBase + kX5000Vmaddr;
 	static const uint8_t s12[12] = {
 		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54
 	};
 	static const uint8_t sPwr[12] = {
 		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x53, 0x50, 0x48, 0x89
 	};
 	static const uint8_t sDispAlloc[12] = {
 		0x55, 0x48, 0x89, 0xE5, 0x53, 0x50, 0xBF, 0xC8, 0x0C, 0x00, 0x00, 0xE8
 	};
 	static const uint8_t sDispInit[12] = {
 		0x55, 0x48, 0x89, 0xE5, 0x41, 0x56, 0x53, 0x48, 0x89, 0xFB, 0x48, 0x8D
 	};
 	static const uint8_t sMask[12] = {
 		0x55, 0x48, 0x89, 0xE5, 0xC7, 0x87, 0xD4, 0x02, 0x00, 0x00, 0x01, 0x01
 	};
 	static const uint8_t sHwInfo[12] = {
 		0x55, 0x48, 0x89, 0xE5, 0x41, 0x56, 0x53, 0x48, 0x81, 0xEC, 0xE0, 0x00
 	};
 	static const uint8_t sAlign[12] = {
 		0x55, 0x48, 0x89, 0xE5, 0x53, 0x50, 0x48, 0x89, 0xFB, 0x48, 0x8B, 0x07
 	};
 	gDispNwAddr = x + 0x611E8ULL;     // AMDRadeonX5000_AMDGFX9Display::nw
 	gDceDispVtbl = x + 0x242248ULL;   // __ZTV28AMDRadeonX5000_AMDDCEDisplay
 	struct Probe {
 		uint64_t off;
 		uint64_t contOff;
 		uint64_t *cont;
 		void *stub;
 		const uint8_t *stock;
 	};
 	Probe probes[] = {
 		{ 0x0DC2ULL, 0x0DCEULL, &gAcStartCont,  (void *)(uintptr_t)&rceAcStart,  s12  },
 		{ 0x71EDEULL, 0x71EEAULL, &gAcHwInitCont, (void *)(uintptr_t)&rceAcHwInit, s12  },
 		{ 0x73346ULL, 0x73353ULL, &gAcHwPwrCont,  (void *)(uintptr_t)&rceAcHwPwr,  sPwr },
 		{ 0x5DA6CULL, 0x5DA78ULL, &gAcTtlCont,    (void *)(uintptr_t)&rceAcTtl,    s12  },
 		{ 0x01FB6ULL, 0x01FC2ULL, &gAcStopCont,   (void *)(uintptr_t)&rceAcStop,   s12  },
 		{ 0x02DE4ULL, 0x02DF0ULL, &gAcCfgDevCont, (void *)(uintptr_t)&rceAcCfgDev, s12  },
 		{ 0x42B8ULL,  0x42C4ULL,  &gAcPwrHwCont,  (void *)(uintptr_t)&rceAcPwrHw,  s12  },
 		{ 0x630DAULL, 0x630EAULL, &gAcDispAllocCont, (void *)(uintptr_t)&rceAcDispAlloc, sDispAlloc },
 		{ 0x6125CULL, 0x61273ULL, &gAcDispInitCont,  (void *)(uintptr_t)&rceAcDispInit,  sDispInit  },
 		{ 0x634BCULL, 0x634CAULL, &gAcMaskCont,      (void *)(uintptr_t)&rceAcMask,      sMask      },
 		{ 0x6352EULL, 0x6353CULL, &gAcHwInfoCont,    (void *)(uintptr_t)&rceAcHwInfo,    sHwInfo    },
 		{ 0x75C50ULL, 0x75C5CULL, &gAcAlignCont,     (void *)(uintptr_t)&rceAcAlign,     sAlign     },
 	};
 	char d2[96];
 	for (unsigned i = 0; i < sizeof(probes) / sizeof(probes[0]); i++) {
 		bool core = (i == 0 || i == 4 || i == 5 || i == 6); // start, stop, configureDevice, powerUpHW
 		if (!core && !gAccProbeAll) continue;
 		*probes[i].cont = x + probes[i].contOff;
 		if (!rcePatchJump(x + probes[i].off, probes[i].stock, 12, probes[i].stub, d2, sizeof(d2))) {
 			snprintf(dbg, dbgLen, "accp@0x%llx %s", (unsigned long long)probes[i].off, d2);
 			return false;
 		}
 	}
 	snprintf(dbg, dbgLen, "accp=ok");
 	return true;
 }
 
 static const uint64_t kGlProbeVa = 0x400001000ULL;
 uint64_t gGlMapCont, gGlUnmapCont, gGlPteCont, gGlVmidCont;
 extern "C" uint64_t rceGlMapOrig(void *self, uint64_t va, void *mem, uint64_t off, uint64_t size, uint32_t flags);
 extern "C" uint64_t rceGlUnmapOrig(void *self, uint64_t va, uint64_t size);
 extern "C" uint64_t rceGlPteOrig(void *self, uint32_t level, uint64_t addr, uint32_t flags, uint32_t idx);
 extern "C" uint64_t rceGlVmidOrig(void *self, unsigned *vmid, void *ch, void *e1, void *e2);
 extern "C" uint64_t rceGlMap(void *self, uint64_t va, void *mem, uint64_t off, uint64_t size, uint32_t flags);
 extern "C" uint64_t rceGlUnmap(void *self, uint64_t va, uint64_t size);
 extern "C" uint64_t rceGlPte(void *self, uint32_t level, uint64_t addr, uint32_t flags, uint32_t idx);
 extern "C" uint64_t rceGlVmid(void *self, unsigned *vmid, void *ch, void *e1, void *e2);
 extern "C" uint32_t rceGlVmidGet(void *self, uint32_t hub, uint32_t flag);
 
 __asm__(
 	".text\n"
 	".globl _rceGlMapOrig\n"
 	"_rceGlMapOrig:\n"
 	"	pushq %rbp\n"
 	"	movq %rsp, %rbp\n"
 	"	pushq %r15\n"
 	"	pushq %r14\n"
 	"	pushq %r13\n"
 	"	pushq %r12\n"
 	"	jmpq *_gGlMapCont(%rip)\n"
 	".globl _rceGlUnmapOrig\n"
 	"_rceGlUnmapOrig:\n"
 	"	pushq %rbp\n"
 	"	movq %rsp, %rbp\n"
 	"	pushq %r15\n"
 	"	pushq %r14\n"
 	"	pushq %rbx\n"
 	"	subq $0x28, %rsp\n"
 	"	jmpq *_gGlUnmapCont(%rip)\n"
 	".globl _rceGlPteOrig\n"
 	"_rceGlPteOrig:\n"
 	"	pushq %rbp\n"
 	"	movq %rsp, %rbp\n"
 	"	movl %ecx, %eax\n"
 	"	shrl $2, %eax\n"
 	"	andl $2, %eax\n"
 	"	jmpq *_gGlPteCont(%rip)\n"
 	".globl _rceGlVmidOrig\n"
 	"_rceGlVmidOrig:\n"
 	"	pushq %rbp\n"
 	"	movq %rsp, %rbp\n"
 	"	pushq %r15\n"
 	"	pushq %r14\n"
 	"	pushq %r13\n"
 	"	pushq %r12\n"
 	"	jmpq *_gGlVmidCont(%rip)\n");
 
 extern "C" uint64_t rceGlMap(void *self, uint64_t va, void *mem, uint64_t off, uint64_t size, uint32_t flags)
{
	unsigned n = ++gGlMapAll;
	__sync_fetch_and_add(&gRceSeq, 1);   // v43: secuencia global (orden prepare/mapVA/commit)
	uint64_t r = (uint64_t)(uintptr_t)__builtin_return_address(0);   // llamador de mapVA
	if (gX5Base && r > gX5Base) r -= gX5Base;
	int pid = proc_selfpid();
	// v28: el run de GL ocurre al login; las muestras "M" solo interesan a partir de ~55 s.
	bool late = false;
	if (gGlT0) {
		uint64_t since = mach_absolute_time() - gGlT0;
		late = since >= 55000000000ULL;
	}
	if (n <= 3) {                        // primeras muestras: prueba de que el hook corre
		char b[150];
		snprintf(b, sizeof(b), "m%d p=%d r=%llx va=%llx sz=%llx fl=%x", n, pid,
		         (unsigned long long)r, (unsigned long long)va,
		         (unsigned long long)size, (unsigned)flags);
		glMark(b);
	}
	if (late && pid != 0 && pid != 201 && gGlPidMaps < 160) {
		gGlPidMaps++;
		char b[150];
		snprintf(b, sizeof(b), "M p=%d r=%llx va=%llx sz=%llx fl=%x", pid,
		         (unsigned long long)r, (unsigned long long)va,
		         (unsigned long long)size, (unsigned)flags);
		glMark(b);
	}
	// Cualquier mapeo (4 KB o rango grande) que cubra la base del task va a la tabla fija.
	if (va < 0x400010000ULL && va + size > 0x400000000ULL) {
		gGlMapHits++;
		glPageNote(va, size, pid, 1);
	}
	return rceGlMapOrig(self, va, mem, off, size, flags);
}
 
 extern "C" uint64_t rceGlUnmap(void *self, uint64_t va, uint64_t size)
{
	unsigned n = ++gGlUnmapAll;
	uint64_t r = (uint64_t)(uintptr_t)__builtin_return_address(0);
	if (gX5Base && r > gX5Base) r -= gX5Base;
	int pid = proc_selfpid();
	bool late = false;
	if (gGlT0) {
		uint64_t since = mach_absolute_time() - gGlT0;
		late = since >= 55000000000ULL;
	}
	if (n <= 2) {
		char b[112];
		snprintf(b, sizeof(b), "u%d p=%d r=%llx va=%llx sz=%llx", n, pid,
		         (unsigned long long)r, (unsigned long long)va, (unsigned long long)size);
		glMark(b);
	}
	if (late && pid != 0 && pid != 201 && gGlPidUnmaps < 80) {
		gGlPidUnmaps++;
		char b[140];
		snprintf(b, sizeof(b), "U p=%d r=%llx va=%llx sz=%llx", pid,
		         (unsigned long long)r, (unsigned long long)va, (unsigned long long)size);
		glMark(b);
	}
	if (va < 0x400010000ULL && va + size > 0x400000000ULL) {
		gGlUnmapHits++;
		glPageNote(va, size, pid, 2);
	}
	return rceGlUnmapOrig(self, va, size);
}
 
 extern "C" uint64_t rceGlPte(void *self, uint32_t level, uint64_t addr, uint32_t flags, uint32_t idx)
 {
 	const uint64_t oa = addr;
 	// v68 (ficha 0002): mismo guard y mismo ajuste que rceVfPte (:2197), porque es la misma funcion y el
 	// mismo VmMapFlags (bit3 = SYSTEM). Solo con gVfFold (el sitio 0x6EF30 ya es este hook de glprobe).
	if (gVfFold && !(flags & 8) && vfLocal(addr)) {
		addr += gVramPhys;
		uint32_t n = gVfPte + 1;
		gVfPte = n;
		if (n == 1) {
			char b[80];
			snprintf(b, sizeof(b), "vf:pte %llx -> %llx", (unsigned long long)oa, (unsigned long long)addr);
			accMark(b);
		}
 	}
 	uint64_t r = rceGlPteOrig(self, level, addr, flags, idx);
 	unsigned n = ++gGlPteAll;
 	int pid = proc_selfpid();
 	if (n <= 3) {
 		char b[128];
 		snprintf(b, sizeof(b), "p%d p=%d lvl=%u va=%llx fl=%x v=%llx",
 		         n, pid, (unsigned)level, (unsigned long long)oa,
 		         (unsigned)flags, (unsigned long long)r);
 		glMark(b);
 	}
 	if ((oa & ~0xFFFULL) == kGlProbeVa && gGlPteHits < 16) {
 		gGlPteHits++;
 		char b[112];
 		snprintf(b, sizeof(b), "P p=%d lvl=%u fl=%x v=%llx",
 		         pid, (unsigned)level, (unsigned)flags, (unsigned long long)r);
 		glMark(b);
 	}
 	if (level == 0 && gGlPteLvl0 < 4 && oa >= 0x400000000ULL && oa < 0x400200000ULL) {
 		gGlPteLvl0++;
 		char b[112];
 		snprintf(b, sizeof(b), "P0 p=%d va=%llx fl=%x v=%llx",
 		         pid, (unsigned long long)oa, (unsigned)flags, (unsigned long long)r);
 		glMark(b);
 	}
 	return r;
 }
 
 // AMDHWVMContext::assignVMID(unsigned&, AMDAccelChannel*, IOAccelEvent**, IOAccelEvent**)
 // 0x55F18 (cont 0x55F24): correlaciona proceso -> VMID -> contexto VM. Sin esto no se puede
 // saber si el task GL mapea su pagina en el VMID que despues usa el canal GFX.
 extern "C" uint64_t rceGlVmid(void *self, unsigned *vmid, void *ch, void *e1, void *e2)
 {
 	uint64_t r = rceGlVmidOrig(self, vmid, ch, e1, e2);
 	if (vmid) {
 		unsigned pn = gGlVmidAcc + 1;
 		gGlVmidAcc = pn;
 		bool logAcc = (pn <= 8 || *vmid == 12);
 		if (gGlVmidHits < 48 || logAcc) {
 			char b[128];
 			snprintf(b, sizeof(b), "V p=%d ctx=%llx vmid=%u ch=%llx",
 			         proc_selfpid(), (unsigned long long)(uintptr_t)self, *vmid,
 			         (unsigned long long)(uintptr_t)ch);
 			if (gGlVmidHits < 48) { gGlVmidHits++; glMark(b); }
 			if (logAcc) accMark(b);
 		}
 	}
 	return r;
 }

 // ficha 0013 (P1): AMDHWVMContext::getAssignedVMID 0x55fe4-0x55ff2. Getter puro:
 // eax = *(uint32_t *)(rdi + 0x118 + 4 * (uint32_t)esi); edx (bool) no se lee, sin
 // comprobaciones ni efectos. El parche de 12 B ocupa 0x55fe4..0x55fef y no toca el
 // siguiente simbolo (0x55ff4); los 3 B finales (0x55ff0-0x55ff2) no se ejecutan
 // porque este wrapper retorna directo al llamador (sin trampolin). Solo registra en
 // acc: las primeras 8 llamadas o cualquier vmid==12; el retorno no se altera.
 extern "C" uint32_t rceGlVmidGet(void *self, uint32_t hub, uint32_t flag)
 {
 	(void)flag;
 	const uint8_t *ctx = (const uint8_t *)self;
 	uint32_t vmid = *(const volatile uint32_t *)(ctx + 0x118 + (size_t)hub * 4u);
 	unsigned n = gGlVmidGetN + 1;
 	gGlVmidGetN = n;
 	if (n <= 8 || vmid == 12) {
 		uint32_t v1 = *(const volatile uint32_t *)(ctx + 0x11c);
 		uint64_t r = (uint64_t)(uintptr_t)__builtin_return_address(0);
 		if (gX5Base && r > gX5Base) r -= gX5Base;
 		char b[128];
 		snprintf(b, sizeof(b), "GV n=%u p=%d ctx=%llx hub=%u vmid=%u v1=%u r=%llx",
 		         n, proc_selfpid(), (unsigned long long)(uintptr_t)self, (unsigned)hub,
 		         (unsigned)vmid, (unsigned)v1, (unsigned long long)r);
 		accMark(b);
 	}
 	return vmid;
 }
 
// ---------------------------------------------------------------------------
// Ficha 0015 (PARTE 2): sonda de contexto VM / VMID (solo con -rceCtxProbe).
// Hook de AMDHWVMM::assignVMID 0x58436-0x58658: prologo stock 12 B
// 55 48 89 e5 41 57 41 56 41 55 41 54 (push rbp; mov rbp,rsp; push r15; push r14;
// push r13; push r12) y continuacion 0x58442 (53 = push rbx). El trampolin reproduce
// los 12 B y salta a esa continuacion; el wrapper conserva los 6 argumentos, las
// salidas y el retorno original (rax). Tras llamar al original lee ctx+0x118/0x11c
// antes y despues; si alguno cambio (asignacion nueva) lo registra SIEMPRE en un
// buffer propio (no gAccLog), junto con ctx, canal, hub, vmid antes/despues, retorno
// y si rceVfInv vio durante la llamada una peticion con ese mismo hub/vmid. La
// correlacion es por hilo (current_thread()) en una tabla de llamadas activas.
// Hilo de vigilancia de GFXHUB (solo lectura): 28ed-28f0, 290d, 290f, 292d, 292f;
// cada 250 ms entre t=10 y t=60 s, despues cada 1 s; solo registra cambios.
// ---------------------------------------------------------------------------
#define CTX_LOG_SIZE 3072
#define CTX_ACT_MAX 16
typedef struct CtxAct { volatile uintptr_t thr; volatile uint64_t vfMask; } CtxAct;
static CtxAct gCtxAct[CTX_ACT_MAX];
static bool gCtxProbe;
static char gCtxLog[CTX_LOG_SIZE];
static size_t gCtxLogLen;
static volatile int gCtxLock;
static volatile int gCtxDirty, gCtxFull;
static int gCtxWatchStarted;
extern "C" uint64_t gAssignVmidCont;
uint64_t gAssignVmidCont;
extern "C" uint64_t rceAssignVmidOrig(void *self, void *ctx, unsigned *vmid, void *ch, void *ev1, void *ev2);
extern "C" uint64_t rceAssignVmid(void *self, void *ctx, unsigned *vmid, void *ch, void *ev1, void *ev2);
__asm__(
	".text\n"
	".globl _rceAssignVmidOrig\n_rceAssignVmidOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gAssignVmidCont(%rip)\n");

static uint64_t ctxUptimeMs(void)
{
	uint64_t abs = 0, ns = 0;
	clock_get_uptime(&abs);
	absolutetime_to_nanoseconds(abs, &ns);
	return ns / 1000000ULL;
}

static void ctxAdd(uint64_t ms, const char *fmt, ...)
{
	char body[192];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(body, sizeof(body), fmt, ap);
	va_end(ap);
	char line[240];
	int n = snprintf(line, sizeof(line), "[t=%llums]%s;", (unsigned long long)ms, body);
	if (n <= 0) return;
	if ((size_t)n >= sizeof(line)) n = (int)sizeof(line) - 1;
	while (__sync_lock_test_and_set(&gCtxLock, 1)) { }
	if (gCtxLogLen + (size_t)n + 1 > sizeof(gCtxLog)) {
		gCtxFull = 1;
		__sync_lock_release(&gCtxLock);
		return;
	}
	memcpy(gCtxLog + gCtxLogLen, line, (size_t)n);
	gCtxLogLen += (size_t)n;
	gCtxLog[gCtxLogLen] = 0;
	gCtxDirty = 1;
	__sync_lock_release(&gCtxLock);
}

static int ctxActAcquire(uintptr_t thr)
{
	if (!thr) return -1;
	for (int i = 0; i < CTX_ACT_MAX; i++) {
		uintptr_t z = 0;
		if (__atomic_compare_exchange_n(&gCtxAct[i].thr, &z, thr, false,
		                                __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
			__atomic_store_n(&gCtxAct[i].vfMask, 0ULL, __ATOMIC_RELAXED);
			return i;
		}
	}
	return -1;
}

static void ctxProbeNoteVfInv(uint32_t hub, uint32_t vmid)
{
	if (!gCtxProbe) return;
	uintptr_t thr = (uintptr_t)current_thread();
	if (!thr) return;
	uint64_t bit = 1ULL << (((hub & 1u) * 32u) + (vmid & 31u));
	for (int i = 0; i < CTX_ACT_MAX; i++) {
		if (__atomic_load_n(&gCtxAct[i].thr, __ATOMIC_ACQUIRE) == thr) {
			__atomic_fetch_or(&gCtxAct[i].vfMask, bit, __ATOMIC_RELAXED);
			return;
		}
	}
}

extern "C" uint64_t rceAssignVmid(void *self, void *ctx, unsigned *vmid, void *ch, void *ev1, void *ev2)
{
	uintptr_t thr = (uintptr_t)current_thread();
	int slot = ctxActAcquire(thr);
	const volatile uint8_t *c = (const volatile uint8_t *)ctx;
	uint32_t b0 = c ? *(const volatile uint32_t *)(c + 0x118) : 0;
	uint32_t b1 = c ? *(const volatile uint32_t *)(c + 0x11c) : 0;
	uint32_t ob = vmid ? *vmid : 0;
	uint64_t r = rceAssignVmidOrig(self, ctx, vmid, ch, ev1, ev2);
	uint32_t a0 = c ? *(const volatile uint32_t *)(c + 0x118) : 0;
	uint32_t a1 = c ? *(const volatile uint32_t *)(c + 0x11c) : 0;
	uint32_t oa = vmid ? *vmid : 0;
	uint64_t mask = slot >= 0 ? __atomic_load_n(&gCtxAct[slot].vfMask, __ATOMIC_RELAXED) : 0ULL;
	if (slot >= 0)
		__atomic_store_n(&gCtxAct[slot].thr, (uintptr_t)0, __ATOMIC_RELEASE);
	if (!c) return r;
	uint64_t ms = 0;
	if (a0 != b0 || a1 != b1) ms = ctxUptimeMs();
	if (a0 != b0) {
		uint32_t nv = a0 ? a0 : oa;
		int vf = slot >= 0 ? (int)((mask >> (0u * 32u + (nv & 31u))) & 1ULL) : -1;
		ctxAdd(ms, "A ctx=%llx ch=%llx h=0 vb=%u va=%u outb=%u outa=%u ret=%llx vf=%d",
		       (unsigned long long)(uintptr_t)ctx, (unsigned long long)(uintptr_t)ch,
		       (unsigned)b0, (unsigned)a0, (unsigned)ob, (unsigned)oa,
		       (unsigned long long)r, vf);
	}
	if (a1 != b1) {
		uint32_t nv = a1 ? a1 : oa;
		int vf = slot >= 0 ? (int)((mask >> (1u * 32u + (nv & 31u))) & 1ULL) : -1;
		ctxAdd(ms, "A ctx=%llx ch=%llx h=1 vb=%u va=%u outb=%u outa=%u ret=%llx vf=%d",
		       (unsigned long long)(uintptr_t)ctx, (unsigned long long)(uintptr_t)ch,
		       (unsigned)b1, (unsigned)a1, (unsigned)ob, (unsigned)oa,
		       (unsigned long long)r, vf);
	}
	return r;
}

static void ctxWatchThread(void *, wait_result_t)
{
	static const uint32_t regs[8] = { 0x28ed, 0x28ee, 0x28ef, 0x28f0, 0x290d, 0x290f, 0x292d, 0x292f };
	uint32_t last[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
	bool warned = false;
	for (;;) {
		uint64_t ms = ctxUptimeMs();
		if (ms < 10000) { IOSleep(20); continue; }
		volatile uint32_t *r = gBar5;
		if (r && gBar5Len > 0x292f) {
			for (unsigned i = 0; i < 8; i++) {
				uint32_t v = r[regs[i]];
				if (v != last[i]) {
					uint32_t old = last[i];
					last[i] = v;
					ctxAdd(ms, "H r=%x %x>%x", regs[i], old, v);
				}
			}
		} else if (!warned) {
			warned = true;
			ctxAdd(ms, "H:no-bar5 r=%d len=%llx", r ? 1 : 0, (unsigned long long)gBar5Len);
		}
		uint64_t next = ms + (ms < 60000 ? 250 : 1000);
		while (ctxUptimeMs() < next) IOSleep(20);
	}
}

static void ctxStartWatch(void)
{
	if (gCtxWatchStarted) return;
	gCtxWatchStarted = 1;
	thread_t th = nullptr;
	if (kernel_thread_start(&ctxWatchThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
	else {
		gCtxWatchStarted = 0;
		ctxAdd(ctxUptimeMs(), "init:watchFAIL");
	}
}

static void ctxPublish(void)
{
	if (!gCtxProbe) return;
	static char snap[CTX_LOG_SIZE + 1];
	while (__sync_lock_test_and_set(&gCtxLock, 1)) { }
	size_t len = gCtxLogLen;
	if (len > CTX_LOG_SIZE) len = CTX_LOG_SIZE;
	memcpy(snap, gCtxLog, len);
	snap[len] = 0;
	unsigned full = gCtxFull ? 1u : 0u;
	__sync_lock_release(&gCtxLock);
	static const char *keys[4] = { "renoirlab-ctx", "renoirlab-ctx2", "renoirlab-ctx3", "renoirlab-ctx4" };
	const size_t chunk = 900;
	char b[960];
	for (unsigned k = 0; k < 4; k++) {
		size_t off = (size_t)k * chunk;
		if (k == 0) {
			size_t take = len < chunk ? len : chunk;
			snprintf(b, sizeof(b), "full=%u len=%u;%.*s", full, (unsigned)len, (int)take, snap);
		} else if (off < len) {
			size_t take = len - off < chunk ? len - off : chunk;
			snprintf(b, sizeof(b), "%.*s", (int)take, snap + off);
		} else {
			b[0] = 0;
		}
		putNvramRaw(keys[k], b);
	}
}

static void ctxMpfixSnapshot(char *out, size_t cap)
{
	if (!out || cap < 8) return;
	out[0] = 0;
	size_t o = 0, n = gAccLogLen, i = 0;
	while (i < n && o + 8 < cap) {
		size_t j = i;
		while (j < n && gAccLog[j] != ';') j++;
		size_t end = j < n ? j + 1 : j;
		bool has = false;
		for (size_t k = i; k + 5 <= j; k++)
			if (memcmp(gAccLog + k, "mpfix", 5) == 0) { has = true; break; }
		if (has) {
			size_t len = end - i;
			size_t room = cap - 1 - o;
			if (len > room) len = room;
			memcpy(out + o, gAccLog + i, len);
			o += len;
			out[o] = 0;
			if (i + len < end) break;
		}
		i = j < n ? j + 1 : n;
	}
	if (!o) snprintf(out, cap, "none");
}

// ---------------------------------------------------------------------------
// Ficha 0016 (1A): contextos de memoria propios. Tras cada AMDHWVMM::assignVMID
// (0x58436; nuevo, ya asignado o tras reset) se leen los 6 registros base/START/END
// del contexto en el hub del canal (GFXHUB hub=0 / MMHUB hub=1) por BAR5, se
// comparan con el VMPD ajustado (ctx+0xb8 + gVramPhys, patron adjustVRAMAddress
// 0x5474e / rceVfInv / rceMapProc) y START=0x400000/END=0x23fffff; si no coinciden
// se escriben por MMIO, se invalida la TLB del VMID por el motor 17 (ctxInvTlbMmio,
// reutilizable por 0018) y se releen. Si algo falla el contexto se bloquea y el gate
// de AMDAccelChannel::submitBuffer (x+0xae79, punto comun de todas las salidas) fija
// eax=0 y salta al epilogo comun 0xb1e7 sin enviar. Guardas: nunca vmid 0 ni hub>1,
// sin MMIO en reposo (gSleeping) ni durante reset (gCtxInReset > 0), sin BAR5/longitud
// o con GFXOFF sin confirmar (hub 0), y fail-closed si faltan gVramPhys/gVramSize/
// gHwMem/raw. Escape -rceNoCtxRepair (tambien off con -rceNoVramFix; no instala con
// -rceCtxProbe para no chocar con la sonda 0015 congelada). Logs ctxfix en acc:.
// ---------------------------------------------------------------------------
#define CTX_REP_MAX 64
typedef struct CtxRepSlot {
	volatile uintptr_t ctx;
	volatile uint32_t hub;
	volatile uint32_t vmid;
	volatile uint32_t blocked;
} CtxRepSlot;
static CtxRepSlot gCtxRepTab[CTX_REP_MAX];
static volatile int gCtxRepLock;
static volatile int gCtxRepTableFull;
static bool gNoCtxRepair;
static volatile int32_t gCtxInReset;
static volatile uint32_t gCtxRepChk, gCtxRepWr, gCtxRepOk, gCtxRepFail, gCtxRepDrop;

static void ctxRepFail(uint32_t why, uint32_t hub, uint32_t vmid,
                       uint64_t bRead, uint64_t bExp,
                       uint32_t sRead, uint32_t sExp,
                       uint32_t eRead, uint32_t eExp)
{
	if (why >= 1 && why <= 11) repHit(&gRepCntCf[why], &gRepFirstCf[why]);
	uint32_t nf = gCtxRepFail + 1;
	gCtxRepFail = nf;
	char m[224];
	if (nf <= 4) {
		snprintf(m, sizeof(m), "ctxfix FAIL n=%u h=%u vm=%u why=%u b=%llx/%llx s=%x/%x e=%x/%x nf=%u",
		         (unsigned)gCtxRepChk, (unsigned)hub, (unsigned)vmid, (unsigned)why,
		         (unsigned long long)bRead, (unsigned long long)bExp,
		         (unsigned)sRead, (unsigned)sExp, (unsigned)eRead, (unsigned)eExp,
		         (unsigned)nf);
	} else if ((nf & 15u) == 0) {
		snprintf(m, sizeof(m), "ctxfix FAIL nf=%u why=%u h=%u vm=%u",
		         (unsigned)nf, (unsigned)why, (unsigned)hub, (unsigned)vmid);
	} else {
		return;
	}
	accMark(m);
}

static bool ctxRepBlockSlot(void *ctx, uint32_t hub, uint32_t vmid)
{
	if (!ctx) return false;
	while (__sync_lock_test_and_set(&gCtxRepLock, 1)) { }
	int same = -1, freeIdx = -1;
	for (int i = 0; i < CTX_REP_MAX; i++) {
		uintptr_t c = __atomic_load_n(&gCtxRepTab[i].ctx, __ATOMIC_RELAXED);
		uint32_t h = __atomic_load_n(&gCtxRepTab[i].hub, __ATOMIC_RELAXED);
		uint32_t b = __atomic_load_n(&gCtxRepTab[i].blocked, __ATOMIC_RELAXED);
		if (c == (uintptr_t)ctx && h == hub) { same = i; break; }
		if (freeIdx < 0 && (c == 0 || b == 0)) freeIdx = i;
	}
	int idx = same >= 0 ? same : freeIdx;
	bool ok = idx >= 0;
	if (ok) {
		if (same < 0) {
			__atomic_store_n(&gCtxRepTab[idx].blocked, 0u, __ATOMIC_RELAXED);
			__atomic_store_n(&gCtxRepTab[idx].ctx, (uintptr_t)0, __ATOMIC_RELAXED);
			__atomic_store_n(&gCtxRepTab[idx].hub, hub, __ATOMIC_RELAXED);
			__atomic_store_n(&gCtxRepTab[idx].vmid, vmid, __ATOMIC_RELAXED);
			__atomic_store_n(&gCtxRepTab[idx].ctx, (uintptr_t)ctx, __ATOMIC_RELEASE);
		} else {
			__atomic_store_n(&gCtxRepTab[idx].vmid, vmid, __ATOMIC_RELAXED);
		}
		__atomic_store_n(&gCtxRepTab[idx].blocked, 1u, __ATOMIC_RELEASE);
		gCtxRepTableFull = 0;
	} else {
		gCtxRepTableFull = 1;
	}
	__sync_lock_release(&gCtxRepLock);
	return ok;
}

static void ctxRepClear(void *ctx, uint32_t hub)
{
	if (!ctx) return;
	while (__sync_lock_test_and_set(&gCtxRepLock, 1)) { }
	for (int i = 0; i < CTX_REP_MAX; i++) {
		uintptr_t c = __atomic_load_n(&gCtxRepTab[i].ctx, __ATOMIC_RELAXED);
		uint32_t h = __atomic_load_n(&gCtxRepTab[i].hub, __ATOMIC_RELAXED);
		if (c == (uintptr_t)ctx && h == hub)
			__atomic_store_n(&gCtxRepTab[i].blocked, 0u, __ATOMIC_RELEASE);
	}
	if (gCtxRepTableFull) {
		for (int i = 0; i < CTX_REP_MAX; i++) {
			if (__atomic_load_n(&gCtxRepTab[i].ctx, __ATOMIC_RELAXED) == 0 ||
			    __atomic_load_n(&gCtxRepTab[i].blocked, __ATOMIC_RELAXED) == 0) {
				gCtxRepTableFull = 0;
				break;
			}
		}
	}
	__sync_lock_release(&gCtxRepLock);
}

// Gate de submitBuffer (0xae79): 1 = ctx bloqueado -> no enviar. Solo lee la tabla
// y (para hub 0/1) el vmid vigente de ese ctx; un hub>1 bloquea sin dereferenciar.
extern "C" uint32_t ctxRepairBlocked(void *ctx)
{
	if (!ctx) return 0;
	const uint8_t *c = (const uint8_t *)ctx;
	bool hit = false;
	uint32_t h = 0xff, vm = 0;
	if (gCtxRepTableFull) { hit = true; }
	if (!hit && gCtxInReset > 0) { hit = true; }
	if (!hit) {
		for (int i = 0; i < CTX_REP_MAX; i++) {
			if (__atomic_load_n(&gCtxRepTab[i].ctx, __ATOMIC_ACQUIRE) != (uintptr_t)ctx) continue;
			if (__atomic_load_n(&gCtxRepTab[i].blocked, __ATOMIC_ACQUIRE) == 0) continue;
			uint32_t eh = __atomic_load_n(&gCtxRepTab[i].hub, __ATOMIC_ACQUIRE);
			uint32_t ev = __atomic_load_n(&gCtxRepTab[i].vmid, __ATOMIC_ACQUIRE);
			if (eh > 1) { hit = true; h = eh; vm = ev; break; }
			uint32_t cur = *(const volatile uint32_t *)(c + 0x118 + (size_t)eh * 4u);
			if (cur == ev) { hit = true; h = eh; vm = ev; break; }
		}
	}
	if (!hit) return 0;
	repHit(&gRepCntGate, &gRepFirstGate);
	if (gSleeping) repHit(&gRepCntGateSleep, &gRepFirstGateSleep);
	uint32_t nd = gCtxRepDrop + 1;
	gCtxRepDrop = nd;
	char m[160];
	if (nd <= 4)
		snprintf(m, sizeof(m), "ctxfix drop n=%u h=%u vm=%u nd=%u",
		         (unsigned)gCtxRepChk, (unsigned)h, (unsigned)vm, (unsigned)nd);
	else if ((nd & 15u) == 0)
		snprintf(m, sizeof(m), "ctxfix drop nd=%u", (unsigned)nd);
	else
		return 1;
	accMark(m);
	return 1;
}

static uint64_t ctxFailBlock(void *ctx, uint32_t hub, uint32_t logVmid, uint32_t blockVmid,
                             uint32_t why, uint64_t bRead, uint64_t bExp,
                             uint32_t sRead, uint32_t sExp, uint32_t eRead, uint32_t eExp)
{
	ctxRepFail(why, hub, logVmid, bRead, bExp, sRead, sExp, eRead, eExp);
	if (ctx && !ctxRepBlockSlot(ctx, hub, blockVmid))
		ctxRepFail(11, hub, logVmid, bRead, bExp, sRead, sExp, eRead, eExp);
	return 0;
}

// Hub del canal igual que assignVMID 0x58457-0x5846f: ch->vtbl+0x218 -> objeto
// -> vtbl+0x138. Cualquier fallo devuelve 0xffffffff (se rechaza sin MMIO).
static uint32_t ctxChannelHub(void *ch)
{
	if (!ch) return 0xffffffffu;
	void **vt = *(void ***)ch;
	if (!vt) return 0xffffffffu;
	typedef void *(*GetObjFn)(void *);
	GetObjFn getObj = (GetObjFn)(uintptr_t)vt[0x218 / 8];
	if (!getObj) return 0xffffffffu;
	void *obj = getObj(ch);
	if (!obj) return 0xffffffffu;
	void **ovt = *(void ***)obj;
	if (!ovt) return 0xffffffffu;
	typedef uint32_t (*GetHubFn)(void *);
	GetHubFn getHub = (GetHubFn)(uintptr_t)ovt[0x138 / 8];
	if (!getHub) return 0xffffffffu;
	return getHub(obj);
}

// Invalidacion de TLB por MMIO de CPU con el motor 17 (GFXHUB/MMHUB). Sin gate de
// boot-arg ni tabla: el llamador comprueba reposo/reset. Devuelve true si
// (ack & mask) == expected. Serializada por gInvTlbLock (ficha 0018 F2): lock al
// entrar y unlock en todos los caminos; si el lock no existe falla cerrado.
static bool ctxInvTlbMmio(uint32_t hub, uint32_t req, uint32_t mask, uint32_t expected,
                          uint32_t rangeLo, uint32_t rangeHi)
{
	IOLock *lk = gInvTlbLock;
	if (!lk) return false;
	IOLockLock(lk);
	bool ok = false;
	if (hub == 0 || hub == 1) {
		volatile uint32_t *r = gBar5;
		uint64_t len = gBar5Len;
		uint32_t lastReg = (hub == 1) ? 0x1A72Au : 0x28EAu;
		if (r && len > lastReg) {
			uint32_t semIdx, reqIdx, ackIdx, loIdx, hiIdx;
			if (hub == 1) {
				semIdx = 0x1A6E2u; reqIdx = 0x1A6F4u; ackIdx = 0x1A706u;
				loIdx = 0x1A729u; hiIdx = 0x1A72Au;
			} else {
				semIdx = 0; reqIdx = 0x28B4u; ackIdx = 0x28C6u;
				loIdx = 0x28E9u; hiIdx = 0x28EAu;
			}
			bool go = true;
			if (hub == 1) {
				bool got = false;
				for (uint32_t i = 0; i < 2000u; i++) {
					if (r[semIdx] & 1u) { got = true; break; }
				}
				if (!got) go = false;
			}
			if (go) {
				r[loIdx] = rangeLo;
				r[hiIdx] = rangeHi;
				r[reqIdx] = req;
				if (hub == 0) (void)r[reqIdx];
				bool ackOk = false;
				for (uint32_t i = 0; i < 2000u; i++) {
					uint32_t ack = r[ackIdx];
					if ((ack & mask) == expected) { ackOk = true; break; }
				}
				if (hub == 1) r[semIdx] = 0;
				ok = ackOk;
			}
		}
	}
	IOLockUnlock(lk);
	return ok;
}

// Ficha 0018: escanea los bloques de 21 dwords de writeVMInvalidateCommand; solo el bloque GC
// (ACK 0x2000+0x8b5..0x8c6) hace la invalidacion CPU engine 17 via ctxInvTlbMmio. La guarda F1
// comprueba por bytes los wrappers de reset de 0016 (48 B8 en x+0x73ea4 y x+0xb736) y cachea
// el resultado en la primera llamada con bloque GC.
static void gfxInvCpuBlocks(uint32_t *dst, uint32_t n)
{
	if (!dst || !n || (n % 21u)) return;
	bool hasGc = false;
	for (uint32_t b = 0; b < n; b += 21) {
		uint32_t *k = dst + b, reg = k[16] >> 2;
		if (k[15] == 0x30000008u && reg >= 0x2000u + 0x8b5u && reg <= 0x2000u + 0x8c6u) { hasGc = true; break; }
	}
	if (!hasGc) return;
	int cpu = __atomic_load_n(&gGfxInvCpu, __ATOMIC_ACQUIRE);
	if (cpu < 0) {
		int nc;
		const char *mk;
		if (gNoGfxInv) {
			nc = 0;
			mk = "gfxinv:cpu=off noinv";
		} else {
			uint64_t x = gHwBase + kX5000Vmaddr;
			bool ok = gHwBase &&
			          *(const volatile uint8_t *)(uintptr_t)(x + 0x73ea4ULL) == 0x48 &&
			          *(const volatile uint8_t *)(uintptr_t)(x + 0x73ea5ULL) == 0xB8 &&
			          *(const volatile uint8_t *)(uintptr_t)(x + 0xb736ULL) == 0x48 &&
			          *(const volatile uint8_t *)(uintptr_t)(x + 0xb737ULL) == 0xB8;
			nc = ok ? 1 : 0;
			mk = ok ? "gfxinv:cpu=on" : "gfxinv:cpu=off guard";
		}
		int expected = -1;
		if (__atomic_compare_exchange_n(&gGfxInvCpu, &expected, nc, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			accMark(mk);
			cpu = nc;
		} else {
			cpu = expected;
		}
	}
	if (cpu != 1) return;
	for (uint32_t b = 0; b < n; b += 21) {
		uint32_t *k = dst + b, reg = k[16] >> 2;
		if (k[15] != 0x30000008u || reg < 0x2000u + 0x8b5u || reg > 0x2000u + 0x8c6u) continue;
		if (gSleeping || gCtxInReset != 0 || !gBar5 || gBar5Len <= 0x28eaULL || !gcReadable(gBar5)) {
			if (gSleeping) repSite(RP_S_TLB);
			__atomic_fetch_add(&gGfxInvSkip, 1u, __ATOMIC_RELAXED);
			continue;
		}
		uint32_t lo = k[2], hi = k[5], req = k[8], mask = k[19], expected = k[18];
		if (!mask) {
			uint32_t nf = __atomic_add_fetch(&gGfxInvFail, 1u, __ATOMIC_RELAXED);
			if (nf <= 2) {
				char m[160];
				snprintf(m, sizeof(m), "gfxinv:FAIL fmt mm=%x ref=%x req=%x lo=%x hi=%x", mask, expected, req, lo, hi);
				accMark(m);
			}
			continue;
		}
		if (ctxInvTlbMmio(0, req, mask, expected, lo, hi)) {
			__atomic_fetch_add(&gGfxInvOk, 1u, __ATOMIC_RELAXED);
		} else {
			uint32_t nf = __atomic_add_fetch(&gGfxInvFail, 1u, __ATOMIC_RELAXED);
			if (nf <= 2) {
				char m[160];
				snprintf(m, sizeof(m), "gfxinv:FAIL mm=%x ref=%x req=%x lo=%x hi=%x", mask, expected, req, lo, hi);
				accMark(m);
			}
		}
	}
}

extern "C" uint64_t gCtxRepCont;
uint64_t gCtxRepCont;
extern "C" uint64_t rceCtxRepOrig(void *vmm, void *ctx, unsigned *vmid, void *ch, void *ev1, void *pb);
extern "C" uint64_t rceCtxRep(void *vmm, void *ctx, unsigned *vmid, void *ch, void *ev1, void *pb);
__asm__(
	".text\n"
	".globl _rceCtxRepOrig\n_rceCtxRepOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gCtxRepCont(%rip)\n");

extern "C" uint64_t rceCtxRep(void *vmm, void *ctx, unsigned *vmidp, void *ch, void *ev1, void *pb)
{
	uint64_t r = rceCtxRepOrig(vmm, ctx, vmidp, ch, ev1, pb);
	repHit(&gRepCntCtxRep, &gRepFirstCtxRep);
	if (gSleeping) repHit(&gRepCntCtxSleep, &gRepFirstCtxSleep);
	uint32_t hub = ctxChannelHub(ch);
	uint32_t vmid = vmidp ? *vmidp : 0;
	if (!ctx) {
		ctxRepFail(1, hub, vmid, 0, 0, 0, 0, 0, 0);
		return 0;
	}
	uint32_t cur = 0;
	if (hub <= 1)
		cur = *(const volatile uint32_t *)((const uint8_t *)ctx + 0x118 + (size_t)hub * 4u);
	uint32_t blockVm = (hub <= 1) ? cur : vmid;
	if ((uint8_t)r == 0)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 10, 0, 0, 0, 0, 0, 0);
	if (hub > 1)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 2, 0, 0, 0, 0, 0, 0);
	if (vmid == 0 || vmid > 15)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 1, 0, 0, 0, 0, 0, 0);
	if (cur != vmid)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 2, 0, 0, 0, 0, 0, 0);
	if (gSleeping && !gSleepNoBlock)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 7, 0, 0, 0, 0, 0, 0);
	if (gCtxInReset > 0)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 6, 0, 0, 0, 0, 0, 0);
	volatile uint32_t *rr = gBar5;
	uint64_t len = gBar5Len;
	uint32_t lastReg = (hub == 1) ? 0x1A78Au : 0x294Au;
	if (!rr || len <= lastReg)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 5, 0, 0, 0, 0, 0, 0);
	if (hub == 0 && !gcReadable(rr))
		return ctxFailBlock(ctx, hub, vmid, blockVm, 5, 0, 0, 0, 0, 0, 0);
	uint64_t vp = gVramPhys;
	uint64_t vs = gVramSize;
	if (!vp || !vs)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 3, 0, 0, 0, 0, 0, 0);
	uint64_t raw = *(const volatile uint64_t *)((const uint8_t *)ctx + 0xb8);
	if (!raw || !gHwMem)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 4, raw, 0, 0, 0, 0, 0);
	uint64_t off = raw;
	const uint8_t *hm = (const uint8_t *)gHwMem;
	uint64_t hbase = *(const volatile uint64_t *)(hm + 0x60);
	if (raw >= hbase) {
		uint64_t lim = hbase + (uint64_t)*(const volatile uint32_t *)(hm + 0x1b8)
		                     * *(const volatile uint64_t *)(hm + 0x40);
		if (raw < lim) off = raw - hbase;
	}
	if (!off)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 4, raw, 0, 0, 0, 0, 0);
	uint64_t expectedBase = off;
	if ((off & ~0xfffULL) < vs) expectedBase = off + vp;
	uint32_t baseIdx = (hub == 1 ? 0x1A72Bu : 0x28EBu) + 2u * vmid;
	uint32_t startIdx = (hub == 1 ? 0x1A74Bu : 0x290Bu) + 2u * vmid;
	uint32_t endIdx = (hub == 1 ? 0x1A76Bu : 0x292Bu) + 2u * vmid;
	uint32_t chk = gCtxRepChk + 1;
	gCtxRepChk = chk;
	uint32_t bLo = rr[baseIdx], bHi = rr[baseIdx + 1];
	uint32_t sLo = rr[startIdx], sHi = rr[startIdx + 1];
	uint32_t eLo = rr[endIdx], eHi = rr[endIdx + 1];
	uint64_t bRd = ((uint64_t)bHi << 32) | bLo;
	uint32_t mism = 0;
	if (bRd != expectedBase) mism |= 1u;
	if (sLo != 0x00400000u || sHi != 0) mism |= 2u;
	if (eLo != 0x0023FFFFFu || eHi != 0) mism |= 4u;
	if (chk <= 4) {
		char m[160];
		snprintf(m, sizeof(m), "ctxfix chk n=%u h=%u vm=%u ok=%u r=%x",
		         (unsigned)chk, (unsigned)hub, (unsigned)vmid,
		         mism ? 0u : 1u, (unsigned)mism);
		accMark(m);
	}
	if (mism) {
		rr[baseIdx] = (uint32_t)expectedBase;
		rr[baseIdx + 1] = (uint32_t)(expectedBase >> 32);
		rr[startIdx] = 0x00400000u;
		rr[startIdx + 1] = 0;
		rr[endIdx] = 0x0023FFFFFu;
		rr[endIdx + 1] = 0;
		uint32_t wr = gCtxRepWr + 1;
		gCtxRepWr = wr;
	}
	uint32_t bit = 1u << vmid;
	bool inv = ctxInvTlbMmio(hub, 0x7C0000u | bit, bit, bit, 0xFFFFFFFFu, 0x1Fu);
	if (!inv)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 8, bRd, expectedBase,
		                    sLo, 0x00400000u, eLo, 0x0023FFFFFu);
	uint32_t nbLo = rr[baseIdx], nbHi = rr[baseIdx + 1];
	uint32_t nsLo = rr[startIdx], nsHi = rr[startIdx + 1];
	uint32_t neLo = rr[endIdx], neHi = rr[endIdx + 1];
	uint64_t nb = ((uint64_t)nbHi << 32) | nbLo;
	if (nb != expectedBase || nsLo != 0x00400000u || nsHi != 0 ||
	    neLo != 0x0023FFFFFu || neHi != 0)
		return ctxFailBlock(ctx, hub, vmid, blockVm, 9, nb, expectedBase,
		                    nsLo, 0x00400000u, neLo, 0x0023FFFFFu);
	ctxRepClear(ctx, hub);
	gCtxRepOk = gCtxRepOk + 1;
	if (mism) {
		uint32_t wr = gCtxRepWr;
		if (wr <= 4) {
			char m[192];
			snprintf(m, sizeof(m), "ctxfix rep n=%u h=%u vm=%u b=%llx>%llx s=%x>%x e=%x>%x",
			         (unsigned)wr, (unsigned)hub, (unsigned)vmid,
			         (unsigned long long)bRd, (unsigned long long)expectedBase,
			         (unsigned)sLo, (unsigned)0x00400000u,
			         (unsigned)eLo, (unsigned)0x0023FFFFFu);
			accMark(m);
		}
	}
	return r;
}

// Gate en AMDAccelChannel::submitBuffer x+0xae79 (12 B stock: leaq -0x138(%rbp),%r12;
// movl $0xe8,%esi; cont x+0xae85 movq %r12,%rdi). En 0xae79 r12=ctx y rsp esta alineado
// a 16; se guardan los volatiles (+flags), se consulta ctxRepairBlocked(r12); si
// bloqueado se fija eax=0 y se salta al epilogo comun 0xb1e7, si no se reproducen los
// 12 B y se continua en 0xae85.
extern "C" uint64_t gCtxGateCont, gCtxGateEpi;
uint64_t gCtxGateCont, gCtxGateEpi;
extern "C" void rceCtxGate(void);
__asm__(
	".text\n"
	".globl _rceCtxGate\n_rceCtxGate:\n"
	"	pushfq\n"
	"	pushq %rax\n pushq %rcx\n pushq %rdx\n pushq %rsi\n pushq %rdi\n"
	"	pushq %r8\n pushq %r9\n pushq %r10\n pushq %r11\n"
	"	movq %r12, %rdi\n"
	"	callq _ctxRepairBlocked\n"
	"	testl %eax, %eax\n"
	"	jne _rceCtxGateAbort\n"
	"	popq %r11\n popq %r10\n popq %r9\n popq %r8\n popq %rdi\n popq %rsi\n popq %rdx\n popq %rcx\n popq %rax\n popfq\n"
	"	leaq -0x138(%rbp), %r12\n"
	"	movl $0xe8, %esi\n"
	"	jmpq *_gCtxGateCont(%rip)\n"
	"_rceCtxGateAbort:\n"
	"	popq %r11\n popq %r10\n popq %r9\n popq %r8\n popq %rdi\n popq %rsi\n popq %rdx\n popq %rcx\n popq %rax\n popfq\n"
	"	xorl %eax, %eax\n"
	"	jmpq *_gCtxGateEpi(%rip)\n");

// Wrappers de reset: gCtxInReset > 0 durante AMDHardware::resetHardware (0x73ea4) y
// AMDAccelChannel::resetHardwareAndReplay (0xb736); prologo stock 12 B y cont 0x53.
extern "C" uint64_t gCtxRstHwCont, gCtxRstReplayCont;
uint64_t gCtxRstHwCont, gCtxRstReplayCont;
extern "C" uint64_t rceCtxRstHwOrig(void *self, uint32_t mask, void *out);
extern "C" uint64_t rceCtxRstHw(void *self, uint32_t mask, void *out);
extern "C" void rceCtxRstReplayOrig(void *self);
extern "C" void rceCtxRstReplay(void *self);
__asm__(
	".text\n"
	".globl _rceCtxRstHwOrig\n_rceCtxRstHwOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gCtxRstHwCont(%rip)\n"
	".globl _rceCtxRstReplayOrig\n_rceCtxRstReplayOrig:\n"
	"	pushq %rbp\n movq %rsp, %rbp\n pushq %r15\n pushq %r14\n pushq %r13\n pushq %r12\n"
	"	jmpq *_gCtxRstReplayCont(%rip)\n");
extern "C" uint64_t rceCtxRstHw(void *self, uint32_t mask, void *out)
{
	gCtxInReset = gCtxInReset + 1;
	uint64_t r = rceCtxRstHwOrig(self, mask, out);
	gCtxInReset = gCtxInReset - 1;
	return r;
}
extern "C" void rceCtxRstReplay(void *self)
{
	gCtxInReset = gCtxInReset + 1;
	rceCtxRstReplayOrig(self);
	gCtxInReset = gCtxInReset - 1;
}

static bool patchCtxRepair(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoVramFix || gNoCtxRepair || gCtxProbe) { snprintf(dbg, dbgLen, "off"); return true; }
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t s12[12] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54 };
	static const uint8_t gate12[12] = { 0x4C, 0x8D, 0xA5, 0xC8, 0xFE, 0xFF, 0xFF, 0xBE, 0xE8, 0x00, 0x00, 0x00 };
	static const uint8_t gateCont[3] = { 0x4C, 0x89, 0xE7 };
	static const uint8_t epi[18] = {
		0x48, 0x81, 0xC4, 0x18, 0x01, 0x00, 0x00, 0x5B, 0x41, 0x5C,
		0x41, 0x5D, 0x41, 0x5E, 0x41, 0x5F, 0x5D, 0xC3
	};
	static const struct { uint64_t off; const uint8_t *st; unsigned n; const char *name; } sites[] = {
		{ 0x58436ULL, s12, 12, "58436" },
		{ 0xae79ULL, gate12, 12, "ae79" },
		{ 0x73ea4ULL, s12, 12, "73ea4" },
		{ 0xb736ULL, s12, 12, "b736" },
	};
	for (unsigned i = 0; i < sizeof(sites) / sizeof(sites[0]); i++) {
		const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)(x + sites[i].off);
		for (unsigned k = 0; k < sites[i].n; k++)
			if (t[k] != sites[i].st[k]) {
				snprintf(dbg, dbgLen, "stock %s+%u=0x%02x", sites[i].name, k, (unsigned)t[k]);
				return false;
			}
	}
	const volatile uint8_t *c1 = (const volatile uint8_t *)(uintptr_t)(x + 0x58442ULL);
	const volatile uint8_t *c2 = (const volatile uint8_t *)(uintptr_t)(x + 0xae85ULL);
	const volatile uint8_t *c3 = (const volatile uint8_t *)(uintptr_t)(x + 0x73eb0ULL);
	const volatile uint8_t *c4 = (const volatile uint8_t *)(uintptr_t)(x + 0xb742ULL);
	if (c1[0] != 0x53) { snprintf(dbg, dbgLen, "cont 58442=0x%02x", (unsigned)c1[0]); return false; }
	for (unsigned k = 0; k < sizeof(gateCont); k++)
		if (c2[k] != gateCont[k]) { snprintf(dbg, dbgLen, "cont ae85+%u=0x%02x", k, (unsigned)c2[k]); return false; }
	if (c3[0] != 0x53) { snprintf(dbg, dbgLen, "cont 73eb0=0x%02x", (unsigned)c3[0]); return false; }
	if (c4[0] != 0x53) { snprintf(dbg, dbgLen, "cont b742=0x%02x", (unsigned)c4[0]); return false; }
	const volatile uint8_t *ep = (const volatile uint8_t *)(uintptr_t)(x + 0xb1e7ULL);
	for (unsigned k = 0; k < sizeof(epi); k++)
		if (ep[k] != epi[k]) { snprintf(dbg, dbgLen, "epi b1e7+%u=0x%02x", k, (unsigned)ep[k]); return false; }
	gCtxRepCont = x + 0x58442ULL;
	gCtxGateCont = x + 0xae85ULL;
	gCtxGateEpi = x + 0xb1e7ULL;
	gCtxRstHwCont = x + 0x73eb0ULL;
	gCtxRstReplayCont = x + 0xb742ULL;
	char d[64];
	if (!rcePatchJump(x + 0x73ea4ULL, s12, sizeof(s12), (void *)(uintptr_t)&rceCtxRstHw, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "jmp 73ea4 %s", d); return false;
	}
	if (!rcePatchJump(x + 0xb736ULL, s12, sizeof(s12), (void *)(uintptr_t)&rceCtxRstReplay, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "jmp b736 %s", d); return false;
	}
	if (!rcePatchJump(x + 0xae79ULL, gate12, sizeof(gate12), (void *)(uintptr_t)&rceCtxGate, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "jmp ae79 %s", d); return false;
	}
	if (!rcePatchJump(x + 0x58436ULL, s12, sizeof(s12), (void *)(uintptr_t)&rceCtxRep, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "jmp 58436 %s", d); return false;
	}
	snprintf(dbg, dbgLen, "4/4");
	return true;
}

static bool patchCtxProbe(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (!gCtxProbe) { if (dbgLen) dbg[0] = 0; return true; }
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t stock12[12] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54
	};
	const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)(x + 0x58436ULL);
	for (unsigned i = 0; i < sizeof(stock12); i++)
		if (t[i] != stock12[i]) {
			snprintf(dbg, dbgLen, "stock 58436+%u=0x%02x", i, (unsigned)t[i]);
			ctxAdd(ctxUptimeMs(), "init:FAIL %s", dbg);
			return false;
		}
	const volatile uint8_t *c = (const volatile uint8_t *)(uintptr_t)(x + 0x58442ULL);
	if (c[0] != 0x53) {
		snprintf(dbg, dbgLen, "cont 58442=0x%02x", (unsigned)c[0]);
		ctxAdd(ctxUptimeMs(), "init:FAIL %s", dbg);
		return false;
	}
	gAssignVmidCont = x + 0x58442ULL;
	if (!rcePatchJump(x + 0x58436ULL, stock12, sizeof(stock12),
	                  (void *)(uintptr_t)&rceAssignVmid, dbg, dbgLen)) {
		ctxAdd(ctxUptimeMs(), "init:FAIL patch %s", dbg);
		return false;
	}
	ctxAdd(ctxUptimeMs(), "init:ok cont=58442 hook=58436");
	ctxStartWatch();
	return true;
}

 // ---------------------------------------------------------------------------
 // AMDAccelMemoryMap::updateGPUPageTable() 0x3A95E (cont 0x3A96E): via ASINCRONA de
 // publicacion de PTEs (por DMA), distinta de commitIntoGPUPageTable->mapVA. Gate:
 // [mgr+0x268] & 1; si esta en 0 no hace nada y devuelve 0 (mismo comportamiento).
 // updateContiguousPTEsWithDMAUsingAddr() 0x56868 (cont 0x56874): el que escribe las PTEs.
 // ---------------------------------------------------------------------------
 extern "C" uint64_t gGlUpdPteCont, gGlDmaUpdCont;
 uint64_t gGlUpdPteCont, gGlDmaUpdCont;
 extern "C" uint64_t rceGlUpdPteOrig(void *map);
 extern "C" uint64_t rceGlDmaUpdOrig(void *self, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5);
 extern "C" uint64_t rceGlUpdPte(void *map);
 extern "C" uint64_t rceGlDmaUpd(void *self, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5);
 
 __asm__(
 	".text\n"
 	".globl _rceGlUpdPteOrig\n"
 	"_rceGlUpdPteOrig:\n"
 	"	movq 0x90(%rdi), %rax\n"
 	"	jmpq *_gGlUpdPteCont(%rip)\n"
 	".globl _rceGlDmaUpdOrig\n"
 	"_rceGlDmaUpdOrig:\n"
 	"	pushq %rbp\n"
 	"	movq %rsp, %rbp\n"
 	"	pushq %r15\n"
 	"	pushq %r14\n"
 	"	pushq %r13\n"
 	"	pushq %r12\n"
 	"	jmpq *_gGlDmaUpdCont(%rip)\n");
 
 extern "C" uint64_t rceGlUpdPte(void *map)
 {
 	void *mgr = map ? *(void **)((uint8_t *)map + 0x90) : nullptr;
 	int gate = (mgr && (*(volatile uint8_t *)((uint8_t *)mgr + 0x268) & 1)) ? 1 : 0;
 	gGlUpdN++;                        // v38: sin tope (el otro contador corta en 10)
 	if (!gate) gGlUpdGate0N++;
 	if (gGlUpdPteHits < 10) {
 		gGlUpdPteHits++;
 		if (!gate) gGlUpdPteGate0++;
 		char b[128];
 		snprintf(b, sizeof(b), "UPD p=%d map=%llx mgr=%llx gate=%d",
 		         proc_selfpid(), (unsigned long long)(uintptr_t)map,
 		         (unsigned long long)(uintptr_t)mgr, gate);
 		glMark(b);
 	}
 	if (!gate) return 0;                 // gate cerrado: Apple tambien devuelve 0 sin tocar nada
 	return rceGlUpdPteOrig(map);
 }
 
 extern "C" uint64_t rceGlDmaUpd(void *self, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
 {
 	if (gGlDmaHits < 10) {
 		gGlDmaHits++;
 		char b[170];
 		snprintf(b, sizeof(b), "DMA p=%d a=%llx/%llx/%llx/%llx/%llx", proc_selfpid(),
 		         (unsigned long long)a1, (unsigned long long)a2, (unsigned long long)a3,
 		         (unsigned long long)a4, (unsigned long long)a5);
 		glMark(b);
 	}
 	// v68 (ficha 0002, Anexo 9): log crudo una sola vez (antes del ajuste de la ficha 0003).
 	if (gVfFold && !gVfDmaMark) {
 		gVfDmaMark = 1;
 		char b[160];
 		snprintf(b, sizeof(b), "vf:dma dst=%llx cnt=%llx addr=%llx fl=%llx inc=%llx",
 		         (unsigned long long)a1, (unsigned long long)a2, (unsigned long long)a3,
 		         (unsigned long long)a4, (unsigned long long)a5);
 		accMark(b);
 	}
 	// ficha 0003: los PTEs que escribe este camino llevan la direccion MC de VRAM; el MMU de la APU
 	// necesita la fisica (MC + MC_VM_FB_OFFSET<<24). Misma guarda que rceVfUpd (bit0 VALID, bit1 SYSTEM
 	// limpio) mas la exclusion de PDE-as-PTE (bit54), como gmc_v9_0.c:1098.
 	if (gVfDma && (a4 & 1) && !(a4 & 2) && !(a4 & (1ULL << 54)) && a3 && a3 < gVramSize) {
 		uint64_t old = a3;
 		a3 += gVramPhys;
 		uint32_t n = gVfUpd + 1;
 		gVfUpd = n;
 		if (n == 1) {
 			char b[96];
 			snprintf(b, sizeof(b), "vf:upd %llx -> %llx", (unsigned long long)old, (unsigned long long)a3);
 			accMark(b);
 		}
 	}
 	return rceGlDmaUpdOrig(self, a1, a2, a3, a4, a5);
 }
 
 
 // AMDHWHandler::mapMemory dispatch (0x4B7AB): es el punto donde IOGraphicsAccelerator2 pide
 // mapear una IOAccelMemory en un task. Lo enganchamos en el dispatch (mov rax,[rsi]; mov rax,
 // [rax+0x138]; ... jmp rax) para no pelear con los branches del prologo: el stub loguea y hace
 // el dispatch original completo. Dice si el mapeo de la pagina de fence se INTENTA.
 extern "C" void rceGlMapMemLog(void *mem, void *task, uint32_t opts);
 extern "C" void rceGlMapMem(void);
 __asm__(
 	".text\n"
 	".globl _rceGlMapMem\n"
 	"_rceGlMapMem:\n"
 	"	pushq %rbp\n"
 	"	movq %rsp, %rbp\n"
 	"	pushq %rbx\n"
 	"	pushq %r12\n"
 	"	pushq %r13\n"
 	"	pushq %r14\n"
 	"	pushq %rcx\n"
 	"	pushq %r8\n"
 	"	pushq %r9\n"
 	"	pushq %r10\n"
 	"	pushq %r11\n"
 	"	movq %rdi, %rbx\n"
 	"	movq %rsi, %r12\n"
 	"	movq %rdx, %r13\n"
 	"	movl %ecx, %r14d\n"
 	"	movq %r12, %rdi\n"
 	"	movq %r13, %rsi\n"
 	"	movl %r14d, %edx\n"
 	"	callq _rceGlMapMemLog\n"
 	"	popq %r11\n"
 	"	popq %r10\n"
 	"	popq %r9\n"
 	"	popq %r8\n"
 	"	popq %rcx\n"
 	"	movq (%r12), %rax\n"
 	"	movq 0x138(%rax), %rax\n"
 	"	movq %r12, %rdi\n"
 	"	movq %r13, %rsi\n"
 	"	movl %r14d, %edx\n"
 	"	popq %r14\n"
 	"	popq %r13\n"
 	"	popq %r12\n"
 	"	popq %rbx\n"
 	"	popq %rbp\n"
 	"	jmpq *%rax\n");
 
 extern "C" void rceGlMapMemLog(void *mem, void *task, uint32_t opts)
 {
 	if (gGlMapMemHits < 64) {   // v28: tope de muestras MM
 		gGlMapMemHits++;
 		char b[140];
 		snprintf(b, sizeof(b), "MM p=%d mem=%llx task=%llx opt=%x", proc_selfpid(),
 		         (unsigned long long)(uintptr_t)mem,
 		         (unsigned long long)(uintptr_t)task, (unsigned)opts);
 		glMark(b);
 	}
 }
// The accelerator-start context can run before/around IOKit service bring-up, so the
// NVRAM write is done from this thread instead of inside the hooks (a synchronous
// NVRAM access there can deadlock the boot).
// v49d (D4 §2): tamano de la ventana del map para el snapshot de pins. Mismas guardas que el resto
// del codigo (rango + pmap + vptr AMDAccelMemoryMap); 0 si el map no es valido.
static uint64_t mdPinMapSz(uint64_t map)
{
	if (!map || map < 0xFFFFFF8000000000ULL || map >= 0xFFFFFFFFF0000000ULL) return 0;
	if (!pmap_find_phys(kernel_pmap, (uintptr_t)map)) return 0;
	if (*(volatile uint64_t *)(uintptr_t)map != gMdMapVt) return 0;
	return *(volatile uint64_t *)((uint8_t *)map + 0x80);
}

// v49d (D4 §2): agrega una linea de snapshot al acumulador (memoria). Si no entra, descarta el
// snapshot mas viejo completo (hasta el primer ';') para no dejar una linea a medias.
static void mdPinAppend(const char *s)
{
	size_t l = 0;
	while (s[l]) l++;
	if (!l) return;
	if (gPinLogLen + l + 2 >= sizeof(gPinLog)) {
		size_t cut = 0;
		while (cut < gPinLogLen && gPinLog[cut] != ';') cut++;
		if (cut < gPinLogLen) cut++;
		if (cut == 0) cut = gPinLogLen;
		memmove(gPinLog, gPinLog + cut, gPinLogLen - cut);
		gPinLogLen -= cut;
	}
	if (gPinLogLen && gPinLogLen + 1 < sizeof(gPinLog)) gPinLog[gPinLogLen++] = ';';
	size_t n = l;
	if (n > sizeof(gPinLog) - 1 - gPinLogLen) n = sizeof(gPinLog) - 1 - gPinLogLen;
	memcpy(gPinLog + gPinLogLen, s, n);
	gPinLogLen += n;
	gPinLog[gPinLogLen] = 0;
	gMdPinDirty = 1;
}

// v49d (D4 §2): snapshot de los pins del pid, SOLO en memoria (lo publica accFlushThread via
// mdPinPublish; el hook NUNCA escribe NVRAM). Rate-limit 1/s por pid y <= MD_PIN_MAX por boot.
//   PIN p=<pid> t=<task> n=<gMvPinN> rt0=<contador> k=<0 rt0|1 barrido> [i:va=.. sz=.. m=.. cov=.. age=ms]
// cov=1 si la ventana del map cubre kGlProbeVa (0x400001000), que es la VA del fault.
static void mdPinSnap(int pid, uint64_t task, int k)
{
	if (!pid || gMdPinN >= MD_PIN_MAX) return;
	uint64_t now = mach_absolute_time();
	int slot = -1;
	for (int i = 0; i < MD_PIN_MAX; i++)
		if (gPinLast[i].used && gPinLast[i].pid == pid) { slot = i; break; }
	if (slot >= 0) {
		if (gPinLast[slot].t && now > gPinLast[slot].t
		    && now - gPinLast[slot].t < 1000000000ULL) return;      // 1 snapshot/s por pid
	} else {
		for (int i = 0; i < MD_PIN_MAX; i++)
			if (!gPinLast[i].used) { slot = i; break; }
		if (slot < 0) {                                              // LRU
			slot = 0;
			for (int i = 1; i < MD_PIN_MAX; i++)
				if (gPinLast[i].t < gPinLast[slot].t) slot = i;
		}
		gPinLast[slot].used = 1;
		gPinLast[slot].pid = pid;
	}
	gPinLast[slot].t = now;
	char out[640];
	int h = snprintf(out, sizeof(out), "PIN p=%d t=%llx n=%u rt0=%u k=%d",
	                 pid, (unsigned long long)task, gMvPinN, gMdRsT0, k);
	if (h <= 0) return;
	size_t o = (size_t)h < sizeof(out) ? (size_t)h : sizeof(out) - 1;
	unsigned pins = gMvPinN > 8 ? 8 : gMvPinN;
	for (unsigned i = 0; i < pins && o + 96 < sizeof(out); i++) {
		if (gMvPinPid[i] != pid) continue;
		uint64_t va = gMvPinVa[i], map = gMvPinMap[i];
		uint64_t sz = mdPinMapSz(map);
		unsigned cov = (sz && va <= kGlProbeVa && va + sz > kGlProbeVa && va + sz >= va) ? 1u : 0u;
		uint64_t age = (now > gMvPinT[i]) ? (now - gMvPinT[i]) / 1000000ULL : 0;   // ms (ticks=ns)
		int m = snprintf(out + o, sizeof(out) - o, " [%u:va=%llx sz=%llx m=%llx cov=%u age=%llu]",
		                 i, (unsigned long long)va, (unsigned long long)sz,
		                 (unsigned long long)map, cov, (unsigned long long)age);
		if (m <= 0) break;
		o += ((size_t)m < sizeof(out) - o) ? (size_t)m : sizeof(out) - 1 - o;
	}
	gMdPinN++;
	mdPinAppend(out);
}

// v49d (D4 §2): publica el acumulador de pins en `renoirlab-pin`. SOLO se llama desde
// accFlushThread (el hook no escribe NVRAM); si no hubo snapshots no escribe nada.
static void mdPinPublish(void)
{
	if (!gPinLogLen) return;
	putNvramRaw("renoirlab-pin", gPinLog);
}

// v51 (presupuesto GL): el driver GL de usuario calcula el presupuesto de su lista de recursos como
// (VRAM_MB<<10) - 524288 KB. Con 512 MB de VRAM da 0 y rechaza todo (VM fault -> reset). El dato sale
// de AMDAccelDevice::getHardwareInfo (X5000 +0xE100), campo +0xE0 de la struct de salida (VRAM en
// bytes). Si es < 1 GB le sumamos 512 MB menos una reserva (128 MB, o v/4 si v < 256 MB), de modo que
// el presupuesto resultante sea v - reserva. Hook de entrada; sin IOLog/NVRAM/locks: solo contadores.
// Independiente de gGlProbe. Escape: -rceNoGlBudget (solo apaga la correccion de +0xE0).
// v52 (RB+): los drivers GL/Metal eligen el chip por el uint32 en out+0x08 (revision). El kernel da 1
// => lo tratan como Vega10 (sin RB+) y no activan DISABLE_DUAL_QUAD con dual-source blending (Skia)
// => cuelgue. Renoir tiene RB+ como Vega12 (rango 0x14..0x27): con 0x15 el driver pone el bit; 0x14
// exacto activa un workaround de Vega12 A0, asi que NO. Solo si device==0x1636 y rev en [1,0x13].
// Escape: -rceNoRbPlus (solo apaga la correccion de +0x08). El hook se instala si hay alguna activa.
static bool gNoGlBudget;                       // -rceNoGlBudget
static bool gNoRbPlus;                         // -rceNoRbPlus
static volatile uint32_t gHwInfoRevOrig, gHwInfoRevNew;
static volatile uint32_t gHwInfoCalls;
static volatile uint64_t gHwInfoOrigVal, gHwInfoNewVal;
static uint32_t gHwInfoPubCalls = 0xFFFFFFFFu;
uint64_t gHwInfoCont;
extern "C" uint32_t rceHwInfoOrig(void *self, void *out);
extern "C" uint32_t rceHwInfo(void *self, void *out);
__asm__(
	".text\n"
	".globl _rceHwInfoOrig\n_rceHwInfoOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %r12\n"
	"	pushq %rbx\n"
	"	testq %rsi, %rsi\n"
	"	jmpq *_gHwInfoCont(%rip)\n");
extern "C" uint32_t rceHwInfo(void *self, void *out)
{
	uint32_t r = rceHwInfoOrig(self, out);
	__sync_fetch_and_add(&gHwInfoCalls, 1);
	if (out && r == 0 && !gNoRbPlus) {
		volatile uint16_t *dp = (volatile uint16_t *)((uint8_t *)out + 0x00);
		volatile uint32_t *rp = (volatile uint32_t *)((uint8_t *)out + 0x08);
		uint32_t rv = *rp;
		if (*dp == 0x1636 && rv >= 1 && rv <= 0x13) {
			*rp = 0x15;
			gHwInfoRevOrig = rv;
			gHwInfoRevNew = 0x15;
		}
	}
	if (out && !gNoGlBudget) {
		volatile uint64_t *vp = (volatile uint64_t *)((uint8_t *)out + 0xE0);
		uint64_t v = *vp;
		if (v != 0 && v < 0x40000000ULL) {
			uint64_t reserve = (v >= 0x10000000ULL) ? 0x8000000ULL : (v / 4);
			uint64_t nv = v + 0x20000000ULL - reserve;
			*vp = nv;
			gHwInfoOrigVal = v;
			gHwInfoNewVal = nv;
		}
	}
	return r;
}
static bool patchGlBudget(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoGlBudget && gNoRbPlus) { snprintf(dbg, dbgLen, "off"); return true; }
	static const uint8_t stock[14] = {0x55,0x48,0x89,0xE5,0x41,0x57,0x41,0x56,0x41,0x54,0x53,0x48,0x85,0xF6};
	uint64_t target = collectionBase + kX5000Vmaddr + 0xE100ULL;
	gHwInfoCont = target + 14;
	return rcePatchJump(target, stock, sizeof(stock), (void *)(uintptr_t)&rceHwInfo, dbg, dbgLen);
}
// Se llama SOLO desde accFlushThread; publica solo cuando cambian las llamadas.
static void glBudgetPublish(void)
{
	uint32_t n = gHwInfoCalls;
	if (n == gHwInfoPubCalls) return;
	gHwInfoPubCalls = n;
	char b[128];
	snprintf(b, sizeof(b), "n=%u in=%llx out=%llx rev=%x>%x", n,
	         (unsigned long long)gHwInfoOrigVal, (unsigned long long)gHwInfoNewVal,
	         (unsigned)gHwInfoRevOrig, (unsigned)gHwInfoRevNew);
	putNvramRaw("renoirlab-glbudget", b);
}

static void skMark(const char *s);
static void accFlushThread(void *, wait_result_t)
{
	for (int i = 0; i < 300; i++) {
		if (gAccDirty) {
			gAccDirty = 0;
			putNvram("renoirlab-acc", gAccLog);
			syncNvram();
		}
		if (gCtxProbe && gCtxDirty && uptimeSeconds() >= 10) {
			gCtxDirty = 0;
			ctxPublish();
			syncNvram();
		}
		if (gGlDirty && gGlLogLen && uptimeSeconds() >= 20) {
			gGlDirty = 0;
			// NVRAM tolera mal variables grandes: partimos el log en dos variables cortas.
			//   renoirlab-gl  = estado del probe (probe:ok/FAIL) + cabecera del log
			//   renoirlab-gl2 = cola (lo cercano al fault) + contadores de los hooks
			char head[760], tailBuf[1000];
			size_t gl = gGlLogLen;
			size_t hn = gl < 520 ? gl : 520;
			memcpy(head, gGlLog, hn);
			head[hn] = 0;
			const char *tp = gl > 850 ? gGlLog + (gl - 850) : gGlLog;
			int tn = snprintf(tailBuf, sizeof(tailBuf),
			                  "%s cnt m=%u u=%u p=%u v=%u upd=%u/g%u dma=%u mm=%u rm=%u cm=%u pm=%u pu=%u hit=%u/%u/%u",
			                  tp, gGlMapAll, gGlUnmapAll, gGlPteAll, gGlVmidHits,
			                  gGlUpdPteHits, gGlUpdPteGate0, gGlDmaHits, gGlMapMemHits,
			                  gGlRemapAll, gGlCommitAll, gGlPidMaps, gGlPidUnmaps,
			                  gGlMapHits, gGlUnmapHits, gGlPteHits);
			// El probe de GL corre al login (>=20 s); a esa altura NVRAM ya es seguro, asi que
			// esta salida NO respeta gQuiet (que existe por el churn del arranque temprano).
			putNvramRaw("renoirlab-gl", gGlProbeInfo);
			putNvramRaw("renoirlab-gl2", tn > 0 ? tailBuf : head);
			putNvramRaw("renoirlab-gl3", head);
			// Tabla de estado por pagina (0x400000000..+0x10000): dice quien mapeo/desmapeo
			// cada pagina de 4 KB y cuando, sin que la tape el churn de WindowServer.
			char tbl[420];
			int to = 0;
			for (unsigned i = 0; i < 16 && to < (int)sizeof(tbl) - 40; i++) {
				if (!gGlPageState[i]) continue;
				to += snprintf(tbl + to, sizeof(tbl) - (size_t)to,
				               "T%u=%llx:p%d:%s:sz%llx@%llums;",
				               i, (unsigned long long)gGlPageVa[i], gGlPagePid[i],
				               gGlPageState[i] == 1 ? "m" : "u",
				               (unsigned long long)gGlPageSz[i],
				               (unsigned long long)gGlPageMs[i]);
			}
			if (to > 0) putNvramRaw("renoirlab-gl4", tbl);
			syncNvram();
		}

		// v12: commits del espacio base del task (token/fence) + primer commit de cada proceso.
		if (gGlCmDirty && gGlCmLen && uptimeSeconds() >= 20) {
			gGlCmDirty = 0;
			const char *cp = gGlCmLog;
			size_t cl = gGlCmLen;
			if (cl > 1000) cp = gGlCmLog + (cl - 1000);
			putNvramRaw("renoirlab-gl5", cp);
			syncNvram();
		}
		// v43/v44 (E6 + F1): MP/MPD/MPC del hook de prepare, en variables propias (renoirlab-md /
		// -mpd / -mpt). El MPC sale desde los 20 s aunque el hook no haya disparado (asi P1 y P2
		// son distinguibles), pero SOLO si el hook esta pedido (gMapDirty): sin -rceMapDirty esta
		// rama no escribe NADA y renoirlab-prep queda entero para glPrepareThread (nivel 2).
		if (gMapDirty && uptimeSeconds() >= 20) {
			static unsigned mdTick;
			mdTick++;
			if (gMdDirty || gMdPDirty || gMdTDirty || gMdPinDirty || gMdNeedBanner || (mdTick & 9) == 1) {
				gMdDirty = 0; gMdPDirty = 0; gMdTDirty = 0; gMdPinDirty = 0;
				mdRsPteProbe();      // v45: PTE real del fence (solo con -rceMapDirtyPte)
				mdPublish();
				mdPinPublish();      // v49d (D4 §2): renoirlab-pin (memoria -> NVRAM, SOLO aca)
				syncNvram();
			}
		}
		// v23: resumen del fix (hooks, maps, commits).
		if (gMvDirty && uptimeSeconds() >= 20) {
			gMvDirty = 0;
			mvBuild();
			putNvramRaw("renoirlab-mv", gMvInfo);
			syncNvram();
		}
		// v17: log del fix del mapa shadow/token (SK) en su propia variable corta.
		if (gGlSkDirty && gGlSkLen && uptimeSeconds() >= 20) {
			gGlSkDirty = 0;
			const char *sp = gGlSkLog;
			size_t sl = gGlSkLen;
			if (sl > 720) sp = gGlSkLog + (sl - 720);
			putNvramRaw("renoirlab-gl7", sp);
			syncNvram();
		}
		// v15: contadores POR PID (no se truncan con el flooding) y estado de la sonda, en su
		// propia variable (renoirlab-gl6) para no competir con el flooding del log de mapVA.
		if (gGlProbe2Done && uptimeSeconds() >= 62) {
			char s6[560] = {};
			int n6 = snprintf(s6, sizeof(s6), "ac=%d mx=%d dbg=%s AC[", gGlP2AcOk, gGlP2MxOk, gGlP2MxDbg);
			size_t o = n6 > 0 ? ((size_t)n6 < sizeof(s6) - 1 ? (size_t)n6 : sizeof(s6) - 1) : 0;
			for (unsigned i = 0; i < gGlAcN && i < 16 && o + 40 < sizeof(s6); i++) {
				int n = snprintf(s6 + o, sizeof(s6) - o, "p%d=%u ", gGlAcPid[i], gGlAcCnt[i]);
				o += n > 0 ? ((size_t)n < sizeof(s6) - o ? (size_t)n : sizeof(s6) - 1 - o) : 0;
			}
			if (o + 12 < sizeof(s6)) {
				int n = snprintf(s6 + o, sizeof(s6) - o, "] MX[");
				if (n > 0 && (size_t)n < sizeof(s6) - o) o += (size_t)n;
			}
			for (unsigned i = 0; i < gGlMxN && i < 16 && o + 40 < sizeof(s6); i++) {
				int n = snprintf(s6 + o, sizeof(s6) - o, "p%d=%u ", gGlMxPid[i], gGlMxCnt[i]);
				o += n > 0 ? ((size_t)n < sizeof(s6) - o ? (size_t)n : sizeof(s6) - 1 - o) : 0;
			}
			if (o + 2 < sizeof(s6))
				snprintf(s6 + o, sizeof(s6) - o, "]");
			putNvramRaw("renoirlab-gl6", s6);
			syncNvram();
		}
		// Log acc (parches/start) en NVRAM crudo: es el unico canal para diagnosticar un start
		// fallido cuando la consola queda tapada por la pantalla en verde. Publicacion acotada.
		{
			static size_t lastAccLen;
			static unsigned accPubs;
			if (uptimeSeconds() >= 20 && gAccLogLen && accPubs < 8 && gAccLogLen != lastAccLen) {
				lastAccLen = gAccLogLen;
				accPubs++;
				const char *ap = gAccLog;
				size_t al = gAccLogLen;
				if (al > 900) ap = gAccLog + (al - 900);
				putNvramRaw("renoirlab-acc2", ap);
				syncNvram();
			}
		}
		glBudgetPublish();   // v51: independiente de gGlProbe/gMapDirty
		// v9/v13b/v14: instalacion diferida y armado a los 60 s.
		if (gGlMapMemPending && uptimeSeconds() >= 60)
			glTryInstallMapMem();
		if (!gGlFixArmed && uptimeSeconds() >= 60)
			gGlFixArmed = 1;
		if (!gGlProbe2Done && uptimeSeconds() >= 60)
			glTryInstallLastProbe();
		IOSleep(500);
	}
}
// v38: prepare DIFERIDO, CONTINUO y por pin (opt-in -rceGlPrepare). Hallazgo del KDK (REA):
//  - IOAccelMemoryMap::prepare (0x52754) NO commitea la PTE salvo que [map+0x10]&0x400
//    (update_pte -> vtable+0x180 = AMDAccelMemoryMap::updateGPUPageTable 0x3A95E, que ya hookeamos);
//  - getLength() (X5 0x3A69E) da la longitud real (redondeada a pagina si el gate esta abierto).
// v38: por cada pin, prepare; si el map CUBRE la pagina del fence (0x400001000), marca el bit
// 0x400 y vuelve a llamar prepare para forzar update_pte/updateGPUPageTable (instala la PTE).
// mvBuild sigue seguro (sin recorrer el ring).
extern "C" uint64_t rceGlCommitOrig(void *map);
static void glPrepareThread(void *, wait_result_t)
{
	char pb[240];
	unsigned logged = 0, doneMask = 0, prepN = 0;
	static uint64_t seenMap[8];
	static unsigned tries[8], prepTries[8];
	uint64_t vu = 0;
	for (int i = 0; i < 240; i++) {
		IOSleep(500);
		if (uptimeSeconds() < 60) continue;
		if (!vu) vu = gRceCollBase + kX5000Vmaddr + 0x232DC0ULL + 0x10ULL;
		unsigned pins = gMvPinN > 8 ? 8 : gMvPinN;
		if (!pins) {
			if (logged < 3) {
				snprintf(pb, sizeof(pb), "PRW why=nopin n=%u", gMvPinN);
				putNvramRaw("renoirlab-prep", pb);
				syncNvram();
				logged++;
			}
			continue;
		}
		uint64_t now = mach_absolute_time();
		unsigned didPrep = 0;
		typedef uint64_t (*gl_len_fn)(void *);
		typedef bool (*gl_prep_fn)(void *);
		gl_len_fn getlen = (gl_len_fn)(uintptr_t)(gRceCollBase + kX5000Vmaddr + 0x3A69EULL);
		gl_prep_fn prep = (gl_prep_fn)(uintptr_t)(gRceCollBase + kX5000Vmaddr + 0x3A622ULL);
		for (unsigned k = 0; k < pins; k++) {
			uint64_t m = gMvPinMap[k], t = gMvPinTask[k], pva = gMvPinVa[k];
			int pid = gMvPinPid[k];
			if (!m || !t || !pva) continue;
			if (seenMap[k] != m) {           // slot reciclado: ficha nueva
				seenMap[k] = m; tries[k] = 0; prepTries[k] = 0; doneMask &= ~(1u << k);
			}
			if (doneMask & (1u << k)) continue;
			uint64_t age = now > gMvPinT[k] ? now - gMvPinT[k] : 0;
			if (age > 4000000000ULL) { doneMask |= (1u << k); continue; }   // >4 s: no tocar
			if (!pmap_find_phys(kernel_pmap, m)) { doneMask |= (1u << k); continue; }
			uint64_t vt = *(volatile uint64_t *)(uintptr_t)m;
			uint64_t mgr = *(volatile uint64_t *)(uintptr_t)(m + 0x90);
			uint64_t len = 0;
			if (vt == vu && getlen) len = getlen((void *)(uintptr_t)m);
			unsigned covF = (len && pva < 0x400020000ULL && pva + len > 0x400000000ULL) ? 1 : 0;   // v40: base completa
			if (logged < 9) {
				uint64_t va  = *(volatile uint64_t *)(uintptr_t)(m + 0x98);
				uint64_t sz  = *(volatile uint64_t *)(uintptr_t)(m + 0x80);
				uint64_t fl  = *(volatile uint64_t *)(uintptr_t)(m + 0x138);
				unsigned gt = (mgr && (*(volatile uint8_t *)(uintptr_t)(mgr + 0x268) & 1)) ? 1 : 0;
				unsigned w  = (*(volatile uint8_t *)(uintptr_t)(m + 0x10) & 1) ? 1 : 0;
				unsigned gw = (unsigned)(fl & 0x10ULL);
				snprintf(pb, sizeof(pb),
				         "PRQ k=%u pid=%d m=%llx t=%llx vt=%llx pva=%llx va=%llx len=%llx sz=%llx fl=%llx gw=%u gt=%u w=%u covF=%u",
				         k, pid, (unsigned long long)m, (unsigned long long)t,
				         (unsigned long long)vt, (unsigned long long)pva, (unsigned long long)va,
				         (unsigned long long)len, (unsigned long long)sz,
				         (unsigned long long)fl, gw, gt, w, covF);
				skMark(pb);
				IOLog(RCE_TAG "glprepare %s\n", pb);
			}
			bool ok = vt == vu && (*(volatile uint8_t *)(uintptr_t)(m + 0x10) & 1) &&
			          mgr && (*(volatile uint8_t *)(uintptr_t)(mgr + 0x268) & 1);
			if (!ok) {
				if (++tries[k] >= 20) { doneMask |= (1u << k); }
				continue;
			}
			uint64_t fl0 = *(volatile uint64_t *)(uintptr_t)(m + 0x138);
			if ((fl0 & 0x10ULL) == 0) {
				// v38: map sin bit de escritura (0x10). El CP escribe el fence: mapearlo no
				// ayuda y tocar maps de display/otros recursos provoco el panic stock de las
				// 12:25 (IOAccelMemoryMapList::removeMapping). Se saltea.
				if (logged < 12) {
					snprintf(pb, sizeof(pb), "PRS skip k=%u pid=%d pva=%llx fl=%llx (sin W)",
					         k, pid, (unsigned long long)pva, (unsigned long long)fl0);
					skMark(pb);
					logged++;
				}
				doneMask |= (1u << k);
				continue;
			}
			unsigned ud0 = gGlUpdN, ug0 = gGlUpdGate0N;
			bool pr = prep((void *)(uintptr_t)m);
			uint64_t rc = 0;
			if (pr && covF) {
				// v41: commit SINCRONICO (commitIntoGPUPageTable 0x3A6F6): llama a mapVA e
				// instala la PTE que usa el CP. updateGPUPageTable (0x3A95E) es el camino
				// asincrono (vimos ud=1/gate=1 y el fault seguia).
				rc = rceGlCommitOrig((void *)(uintptr_t)m);
			}
			unsigned ud = gGlUpdN - ud0, ug = gGlUpdGate0N - ug0;
			uint64_t fl2 = *(volatile uint64_t *)(uintptr_t)(m + 0x138);
			uint64_t lva = *(volatile uint64_t *)(uintptr_t)(m + 0x98);
			snprintf(pb, sizeof(pb),
				         "PRT k=%u pid=%d m=%llx t=%llx pva=%llx len=%llx cov=%u fl=%llx gw=%u r=%u rc=%llx cn=%u g0=%u g1=%u ud=%u/%u",
			         k, pid, (unsigned long long)m, (unsigned long long)t, (unsigned long long)pva,
			         (unsigned long long)len, covF, (unsigned long long)fl2,
			         (unsigned)(fl2 & 0x10ULL), pr ? 1u : 0u, (unsigned long long)rc,
			         gGlPrepCommitN, gGlPrepCommitG0, gGlPrepCommitG1, ud, ug);
			skMark(pb);
			putNvramRaw("renoirlab-prep", pb);
			syncNvram();
			gGlPrepDone = 1;
			didPrep++;
			prepN++;
			logged++;
			IOLog(RCE_TAG "glprepare %s\n", pb);
			if (pr) {
				doneMask |= (1u << k);
				if (covF) {
					snprintf(pb, sizeof(pb), "PRF fence k=%u pid=%d m=%llx pva=%llx len=%llx lva=%llx rc=%llx ud=%u/%u",
					         k, pid, (unsigned long long)m, (unsigned long long)pva,
					         (unsigned long long)len, (unsigned long long)lva, (unsigned long long)rc, ud, ug);
					skMark(pb);
					putNvramRaw("renoirlab-prep", pb);
					syncNvram();
				}
			} else if (++prepTries[k] >= 3) {
				doneMask |= (1u << k);
			}
		}
		// v42: refresco periodico (~1 s) del commit sincronico de los maps ya preparados, para
		// que las paginas del data buffer sigan mapeadas hasta el submit del test (si Apple las
		// libera o quedan viejas, se re-instalan).
		// v43 (E4/DECISION §6.4): APAGADO por defecto (detras de -rceMapDirtyRef) y blindado
		// con los cuatro filtros que le faltaban, porque con el hook de prepare este refresco
		// ya no aporta y es el principal candidato a panic ("IOGMD: not wired") y a multiplicar
		// el desorden de PTEs (un IB de DMA + invalidacion por map y por segundo).
		if (gMapDirtyRef && (i & 1) == 0) {
			unsigned ref = 0;
			uint64_t nowr = mach_absolute_time();
			for (unsigned z = 0; z < gGlRingN && z < 64 && ref < 8; z++) {
				uint64_t rm = gGlRingSeen[z];
				if (!rm || rm < 0xFFFFFF8000000000ULL || rm >= 0xFFFFFFFFF0000000ULL) continue;
				if (!pmap_find_phys(kernel_pmap, rm)) continue;
				if (*(volatile uint64_t *)(uintptr_t)rm != vu) continue;
				if (!(*(volatile uint8_t *)(uintptr_t)(rm + 0x10) & 1)) continue;   // 2) wired
				uint64_t rmgr = *(volatile uint64_t *)(uintptr_t)(rm + 0x90);
				if (!rmgr || !pmap_find_phys(kernel_pmap, rmgr)) continue;
				if (!(*(volatile uint8_t *)(uintptr_t)(rmgr + 0x268) & 1)) continue;  // gate=1
				uint64_t rfl = *(volatile uint64_t *)(uintptr_t)(rm + 0x138);
				if ((rfl & 0x10ULL) == 0) continue;                                  // 3) escribible
				uint64_t rva = *(volatile uint64_t *)(uintptr_t)(rm + 0x98);
				if (rva < 0x400000000ULL || rva >= 0x400020000ULL) continue;         // 4) ventana
				uint64_t rlen = getlen ? getlen((void *)(uintptr_t)rm) : 0;
				if (!rlen || rva + rlen <= 0x400000000ULL) continue;
				int live = 0;                                                        // 5) liveness
				for (unsigned q = 0; q < gMdMapN && q < MD_MAP_MAX; q++)
					if (gMdMap[q] == rm && gMdMapT[q] && nowr > gMdMapT[q] &&
					    (nowr - gMdMapT[q]) < 5000000000ULL) { live = 1; break; }
				if (!live) continue;                                                 // >5 s: no tocar
				rceGlCommitOrig((void *)(uintptr_t)rm);
				ref++;
			}
		}
		if (didPrep) {
			snprintf(pb, sizeof(pb), "PRC maps=%u done=%u prep=%u cn=%u g0=%u g1=%u ud=%u u0=%u",
			         pins, doneMask, prepN, gGlPrepCommitN, gGlPrepCommitG0, gGlPrepCommitG1,
			         gGlUpdN, gGlUpdGate0N);
			skMark(pb);
			putNvramRaw("renoirlab-prep", pb);
			syncNvram();
		}

		// v40: barrido del ring (maps capturados por AMDAccelMemoryMap::init) buscando TODOS los
		// maps que intersectan la base del contexto (0x400000000..0x40001FFFF) y son escribibles. Filtros: pagina viva
		// (pmap_find_phys), vptr del AMDAccelMemoryMap, wired, mgr con gate=1 y fl&0x10. Mismo
		// patron que glFixTokenMap (v31) para no tocar punteros colgados.
		if (gGlRingN < 64) {
			unsigned found = 0, prepped = 0;
			for (unsigned rk = 0; rk < gMvN && rk < MV_MAX; rk++) {
				uint64_t rm = gMvMap[rk];
				if (!rm) continue;
				unsigned seen = 0;
				for (unsigned z = 0; z < gGlRingN && z < 64; z++)
					if (gGlRingSeen[z] == rm) { seen = 1; break; }
				if (seen) continue;
				if (!pmap_find_phys(kernel_pmap, rm)) continue;
				if (*(volatile uint64_t *)(uintptr_t)rm != vu) continue;
				uint64_t rva = *(volatile uint64_t *)(uintptr_t)(rm + 0x98);
				if (rva >= 0x400020000ULL) continue;
				if (!(*(volatile uint8_t *)(uintptr_t)(rm + 0x10) & 1)) continue;
				uint64_t rmgr = *(volatile uint64_t *)(uintptr_t)(rm + 0x90);
				if (!rmgr || !(*(volatile uint8_t *)(uintptr_t)(rmgr + 0x268) & 1)) continue;
				uint64_t rfl = *(volatile uint64_t *)(uintptr_t)(rm + 0x138);
				if (!(rfl & 0x10ULL)) continue;
				uint64_t rlen = getlen ? getlen((void *)(uintptr_t)rm) : 0;
				if (!rlen || rva + rlen <= 0x400000000ULL) continue;
				found++;
				unsigned ud0 = gGlUpdN, ug0 = gGlUpdGate0N;
				bool rpr = prep((void *)(uintptr_t)rm);
				uint64_t rrc = 0;
				if (rpr) rrc = rceGlCommitOrig((void *)(uintptr_t)rm);
				unsigned rud = gGlUpdN - ud0, rug = gGlUpdGate0N - ug0;
				if (gGlRingN < 64) gGlRingSeen[gGlRingN++] = rm;
				prepped++;
				snprintf(pb, sizeof(pb),
				         "PRS t=%llx va=%llx len=%llx fl=%llx r=%u rc=%llx ud=%u/%u",
				         (unsigned long long)rmgr, (unsigned long long)rva,
				         (unsigned long long)rlen, (unsigned long long)rfl,
				         rpr ? 1u : 0u, (unsigned long long)rrc, rud, rug);
				skMark(pb);
				putNvramRaw("renoirlab-prs", pb);
				syncNvram();
				IOLog(RCE_TAG "glprepare %s\n", pb);
				if (prepped >= 8) break;
			}
			if (logged < 15) {
				snprintf(pb, sizeof(pb), "PSN ring=%llu found=%u prep=%u seen=%u ud=%u u0=%u",
				         (unsigned long long)gMvN, found, prepped, gGlRingN, gGlUpdN, gGlUpdGate0N);
				skMark(pb);
				putNvramRaw("renoirlab-prs", pb);
				syncNvram();
				logged++;
			}
		}
	}
}

static void startAccFlusher(void)
{
	thread_t th = nullptr;
	if (!gNoFlusher && kernel_thread_start(&accFlushThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
	if (gGlPrepare && kernel_thread_start(&glPrepareThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
}
 
 // Diagnostic only (-rceAlive): keep the accelerator state on the verbose console so a
 // photo of a hung boot shows it even when the NVRAM writes do not land. Prints the
 // patch summary (x5b/x6b status) plus the tail of the acc log every 3 s.
 static bool gAlive;
 static uint64_t uptimeSeconds(void);
 static void aliveThread(void *, wait_result_t)
 {
 	for (int i = 0; i < 400; i++) {
 		IOSleep(3000);
 		size_t n = gAccLogLen;
 		const char *tail = gAccLog;
 		if (n > 420) tail = gAccLog + (n - 420);
 		IOLog(RCE_TAG "ALIVE t=%llu vphys=%llx patch[%s] acc[%s]\n",
 		      (unsigned long long)uptimeSeconds(), (unsigned long long)gVramPhys,
 		      gPatchInfo[0] ? gPatchInfo : "-", tail);
 	}
 }
 static void startAlive(void)
{
	thread_t th = nullptr;
	if (kernel_thread_start(&aliveThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
}
extern "C" uint64_t gGlAddChCont;
uint64_t gGlAddChCont;
extern "C" uint64_t rceGlAddChOrig(void *res, void *ch, uint32_t flags);
static void mvBuild(void)
{
	// v36: el flusher vuelve a NO recorrer el ring. v28 lo recorria y dereferenciaba
	// gMvMap[i]+0x98; si la app murio ese map esta liberado => use-after-free => panic
	// (Kernel-2026-12-11-120403: CR2=map+0x98, RIP dentro de mvBuild inlined en accFlushThread).
	// Solo publica los pins copiados cuando estaban vivos.
	unsigned n = gMvN > MV_MAX ? MV_MAX : gMvN;
	char b[240];
	snprintf(b, sizeof(b), "h=%u h2=%u al=%u n=%u pin=%u pva=%llx pm=%llx pt=%llx c2=%u seq=%llu",
	         gMvHookState, gInitHookState, gAlHookState, n, gMvPinN,
	         (unsigned long long)(gMvPinN ? gMvPinVa[0] : 0),
	         (unsigned long long)(gMvPinN ? gMvPinMap[0] : 0),
	         (unsigned long long)(gMvPinN ? gMvPinTask[0] : 0),
	         gMv2Commits, (unsigned long long)gMvN);
	memcpy(gMvInfo, b, sizeof(gMvInfo));
}
static void mvSummary(void)
{
	mvBuild();
	gMvDirty = 1;
}
static bool rcePatchEntryAbs(uint64_t target, void *stub, char *dbg, size_t dbgLen)
{
	// v25: el valor anterior (0x41 0x52 ... 0x48 0x89) no era el prologo de este build: el real
	// push r12 y mov r15,rcx dan 0x41 0x54 ... 0x49 0x89 0xCF. Eso hacia fallar la validacion
	// (renoirlab-mv h2=2) y el hook nunca se instalaba.
	// v26: salto ABSOLUTO (movabs rax,imm64; jmp rax). El E9 rel32 no alcanza: el stub vive en
	// la zona del kernel (~0xffffff80...) y el target en la de kexts (~0xffffff7f...), > 2 GiB.
	// Con el jmp relativo el destino se truncaba (p.ej. 0xffffff7f1967a858) y el primer init
	// despues de instalar el hook paniqueaba por instruction-fetch a los 60 s (boots 09:01/09:03).
	static const uint8_t stock[14] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x53, 0x49, 0x89, 0xCF
	};
	const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)target;
	for (unsigned i = 0; i < sizeof(stock); i++) {
		if (t[i] != stock[i]) {
			snprintf(dbg, dbgLen, "bytes=%02x%02x%02x%02x", t[0], t[1], t[2], t[3]);
			return false;
		}
	}
	uint8_t code[12];
	code[0] = 0x48; code[1] = 0xB8;                 // movabs rax, imm64
	uint64_t a = (uint64_t)(uintptr_t)stub;
	for (unsigned i = 0; i < 8; i++) code[2 + i] = (uint8_t)(a >> (8 * i));
	code[10] = 0xFF; code[11] = 0xE0;               // jmp rax
	unsigned ppn = pmap_find_phys(kernel_pmap, target);
	if (!ppn) { snprintf(dbg, dbgLen, "nopfn"); return false; }
	uint64_t paddr = ((uint64_t)ppn << 12) | (target & 0xFFFULL);
	uint64_t lo, hi;
	memcpy(&lo, code, 8);
	memcpy(&hi, code + 8, 4);
	ml_phys_write_double(paddr, lo);
	ml_phys_write(paddr + 8, (uint32_t)hi);
	return true;
}

// v24: AMDAccelMemoryMap::init (0x3A3B4) es el constructor REAL de los maps de X5000 (n=0 demostro
// que initWithVidMemoryOptions/assign/allocate no participan en estos buffers). Su prologo real son
// 14 bytes (push rbp; mov rbp,rsp; push r15/r14/r12/rbx; mov r15,rcx) y la ultima instruccion
// arranca en el byte 12, por eso va con salto absoluto de 12 bytes + stub que replica los 14 y
// continua en 0x3A3C2.
extern "C" uint64_t gInitCont;
uint64_t gInitCont;
extern "C" void rceInitHook(void);
__asm__(
	".text\n"
	".globl _rceInitHook\n"
	"_rceInitHook:\n"
	// v26: ring de 1024. rax es libre al entrar (el prologo original no lo usa y la continuacion
	// lo escribe con mov 0x1e80(%rsi),%rax), asi que sirve de indice sin tocar los argumentos.
	"	movq _gMvN(%rip), %r10\n"
	"	movq %r10, %rax\n"
	"	andq $1023, %rax\n"
	"	leaq _gMvMap(%rip), %r11\n"
	"	movq %rdi, (%r11,%rax,8)\n"
	"	leaq _gMvTask(%rip), %r11\n"
	"	movq %rdx, (%r11,%rax,8)\n"
	"	incq %r10\n"
	"	movq %r10, _gMvN(%rip)\n"
	"	movl $1, _gMvDirty(%rip)\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %r12\n"
	"	pushq %rbx\n"
	"	movq %rcx, %r15\n"
	"	jmpq *_gInitCont(%rip)\n");

static void mvNote(uint64_t map, uint64_t task)
{
	if (!gGlFixArmed || !map) return;
	int pid = proc_selfpid();
	if (pid == 201 || pid == 0) return;
	if (task < 0xFFFFFF8000000000ULL) return;
	for (unsigned i = 0; i < MV_MAX; i++)
		if (gMvMap[i] == map) return;
	unsigned i = (unsigned)(gMvN & MV_MASK);   // ring: pisa el mas viejo
	gMvMap[i] = map; gMvTask[i] = task; gMvVa[i] = 0;
	gMvN++;
	mvSummary();
}
static void agNote(uint64_t map, uint64_t va)
{
	if (!gGlFixArmed || !map) return;
	int pid = proc_selfpid();
	if (pid == 201 || pid == 0) return;
	uint64_t task = *(volatile uint64_t *)((uint8_t *)(uintptr_t)map + 0x90);
	mvPin((uint64_t)(uintptr_t)map, task, va);   // v29: si assignGPUVirtualAddress dispara
	for (unsigned i = 0; i < MV_MAX; i++) {
		if (gMvMap[i] != map) continue;
		gMvVa[i] = va;
		if (!gMvTask[i]) gMvTask[i] = task;
		mvSummary();
		return;
	}
	mvNote(map, task);
	for (unsigned i = 0; i < MV_MAX; i++)
		if (gMvMap[i] == map) gMvVa[i] = va;
}

extern "C" uint64_t gMvCont, gAgCont;
uint64_t gMvCont, gAgCont;
extern "C" uint64_t rceMvOrig(void *, void *, void *, void *, void *, void *, void *, void *);
extern "C" uint64_t rceMvHook(void *, void *, void *, void *, void *, void *, void *, void *);
extern "C" uint64_t rceAgOrig(void *, uint64_t);
extern "C" uint64_t rceAgHook(void *, uint64_t);
__asm__(
	".text\n"
	".globl _rceMvOrig\n"
	"_rceMvOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %r13\n"
	"	pushq %r12\n"
	"	jmpq *_gMvCont(%rip)\n"
	".globl _rceAgOrig\n"
	"_rceAgOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %rbx\n"
	"	pushq %rax\n"
	"	movl 0x10(%rdi), %ebx\n"
	"	testb $1, %bl\n"
	"	jmpq *_gAgCont(%rip)\n");

extern "C" uint64_t rceMvHook(void *map, void *accel, void *shared, void *task,
                              void *flags, void *len, void *op, void *type)
{
	uint64_t r = rceMvOrig(map, accel, shared, task, flags, len, op, type);
	mvNote((uint64_t)(uintptr_t)map, (uint64_t)(uintptr_t)task);
	return r;
}
extern "C" uint64_t rceAgHook(void *map, uint64_t va)
{
	mvNote((uint64_t)(uintptr_t)map,
	       *(volatile uint64_t *)((uint8_t *)map + 0x90));
	agNote((uint64_t)(uintptr_t)map, va);
	return rceAgOrig(map, va);
}

// v21: IOAccelTask::allocate (IOAccelF2 0x392A2): captura (task, map) cuando se asigna el rango de
// VA de un memory map. Es el unico punto donde el map real aparece junto a su task, sin adivinar.
extern "C" uint64_t gI2AllocCont;
uint64_t gI2AllocCont;
extern "C" uint64_t rceI2AllocOrig(void *task, void *map);
extern "C" uint64_t rceI2Alloc(void *task, void *map);
__asm__(
	".text\n"
	".globl _rceI2AllocOrig\n"
	"_rceI2AllocOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %r13\n"
	"	pushq %r12\n"
	"	jmpq *_gI2AllocCont(%rip)\n");

extern "C" uint64_t rceI2Alloc(void *task, void *map)
{
	uint64_t r = rceI2AllocOrig(task, map);
	if (gGlFixArmed && task && map) {
		int pid = proc_selfpid();
		if (pid != 201 && pid != 0) {
			uint64_t va = *(volatile uint64_t *)((uint8_t *)map + 0x98);
			static volatile int once;
			if (gAlN < GL_AL_MAX) {
				unsigned i = gAlN++;
				gAlMap[i] = (uint64_t)(uintptr_t)map;
				gAlTask[i] = (uint64_t)(uintptr_t)task;
			}
			char b[130];
			if (!once) {
				once = 1;
				snprintf(b, sizeof(b), "AL ok p=%d t=%llx m=%llx va=%llx", pid,
				         (unsigned long long)(uintptr_t)task,
				         (unsigned long long)(uintptr_t)map, (unsigned long long)va);
				skMark(b);
			}
		}
	}
	return r;
}

extern "C" uint64_t rceGlAddCh(void *res, void *ch, uint32_t flags);
extern "C" void rceGlMapMemLog2(void *mem, void *task, uint32_t opts);
extern "C" void rceGlMapMem2(void);
static uint64_t gGlAddChTarget;
static volatile unsigned gGlAddChAll, gGlMapMem2All;
// v15: contadores POR PID (no se truncan con el flooding); se publican en renoirlab-gl6.
static void p2Note(int pid, int isMx)
{
	if (isMx) {
		for (unsigned i = 0; i < gGlMxN && i < 16; i++)
			if (gGlMxPid[i] == pid) { gGlMxCnt[i]++; return; }
		if (gGlMxN < 16) { gGlMxPid[gGlMxN] = pid; gGlMxCnt[gGlMxN] = 1; gGlMxN++; }
	} else {
		for (unsigned i = 0; i < gGlAcN && i < 16; i++)
			if (gGlAcPid[i] == pid) { gGlAcCnt[i]++; return; }
		if (gGlAcN < 16) { gGlAcPid[gGlAcN] = pid; gGlAcCnt[gGlAcN] = 1; gGlAcN++; }
	}
}

__asm__(
	".text\n"
	".globl _rceGlAddChOrig\n"
	"_rceGlAddChOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %r13\n"
	"	pushq %r12\n"
	"	jmpq *_gGlAddChCont(%rip)\n"
	".globl _rceGlMapMem2\n"
	"_rceGlMapMem2:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %rbx\n"
	"	pushq %r12\n"
	"	pushq %r13\n"
	"	pushq %r14\n"
	"	pushq %rcx\n"
	"	pushq %r8\n"
	"	pushq %r9\n"
	"	pushq %r10\n"
	"	pushq %r11\n"
	"	movq %rdi, %rbx\n"
	"	movq %rsi, %r12\n"
	"	movq %rdx, %r13\n"
	"	movl %ecx, %r14d\n"
	"	movq %r12, %rdi\n"
	"	movq %r13, %rsi\n"
	"	movl %r14d, %edx\n"
	"	callq _rceGlMapMemLog2\n"
	"	popq %r11\n"
	"	popq %r10\n"
	"	popq %r9\n"
	"	popq %r8\n"
	"	popq %rcx\n"
	"	movq (%r12), %rax\n"
	"	movq 0x138(%rax), %rax\n"
	"	movq %r12, %rdi\n"
	"	movq %r13, %rsi\n"
	"	movl %r14d, %edx\n"
	"	popq %r14\n"
	"	popq %r13\n"
	"	popq %r12\n"
	"	popq %rbx\n"
	"	popq %rbp\n"
	"	jmpq *%rax\n");

extern "C" uint64_t rceGlAddCh(void *res, void *ch, uint32_t flags)
{
	unsigned n = ++gGlAddChAll;
	int pid = proc_selfpid();
	p2Note(pid, 0);
	if (pid != 201 && pid != 0 && p2Get(pid, 0) <= 8) {
		// v16: el addToChannel base (IOAccelResource2::addToChannel, IOAccelF2 0x24100) delega
		// segun el "kind" [res+0x14]: 1 -> [res+0xf8], 4 -> [res+0xe8], 0x82 -> [res+0xe0].
		// Cualquier otro kind NO mapea nada. Logueamos kind + los tres delegados.
		uint8_t kind = res ? *(volatile uint8_t *)((uint8_t *)res + 0x14) : 0;
		uint64_t d0 = res ? *(uint64_t *)((uint8_t *)res + 0xe0) : 0;
		uint64_t d8 = res ? *(uint64_t *)((uint8_t *)res + 0xe8) : 0;
		uint64_t f8 = res ? *(uint64_t *)((uint8_t *)res + 0xf8) : 0;
		// v17: map del recurso ([res+0x40], el que usa getGPUVirtualAddressForUserProcess), su
		// page table ([res+0x38]) y el slot 0x228 del vtable del canal (el metodo que mapea).
		uint64_t rmap = res ? *(uint64_t *)((uint8_t *)res + 0x40) : 0;
		uint64_t rpt  = res ? *(uint64_t *)((uint8_t *)res + 0x38) : 0;
		uint64_t f228 = 0;
		if (ch) {
			uint64_t cvt = *(volatile uint64_t *)ch;
			if (cvt >= 0xFFFFFF8000000000ULL)
				f228 = *(volatile uint64_t *)((uint8_t *)(uintptr_t)cvt + 0x228);
		}
		char b[240];
		snprintf(b, sizeof(b), "AC p=%d res=%llx ch=%llx fl=%x k=%02x m=%llx pt=%llx f228=%llx "
		         "e0=%llx e8=%llx f8=%llx", pid,
		         (unsigned long long)(uintptr_t)res, (unsigned long long)(uintptr_t)ch,
		         (unsigned)flags, (unsigned)kind, (unsigned long long)rmap,
		         (unsigned long long)rpt, (unsigned long long)f228,
		         (unsigned long long)d0, (unsigned long long)d8, (unsigned long long)f8);
		cmMark(b);
	}
	return rceGlAddChOrig(res, ch, flags);
}

extern "C" void rceGlMapMemLog2(void *mem, void *task, uint32_t opts)
{
	unsigned n = ++gGlMapMem2All;
	int pid = proc_selfpid();
	p2Note(pid, 1);
	if (pid != 201 && pid != 0 && n <= 20) {
		char b[160];
		snprintf(b, sizeof(b), "MX p=%d mem=%llx task=%llx opt=%x", pid,
		         (unsigned long long)(uintptr_t)mem, (unsigned long long)(uintptr_t)task,
		         (unsigned)opts);
		cmMark(b);
	}
}

// v17: resolver IOAccelTask::searchMapForGPUVirtualAddress (IOAccelF2 + 0x39BE8) y validarla por
// prologo. Si no se puede verificar, el fix del shadow/token queda apagado (sin riesgo).
static void glInitSearchFix(void)
{
	if (gI2SearchMap) return;
	char d[96];
	uint64_t sz = 0;
	uint64_t b = findKextBaseAny("IOAcceleratorFamily2", d, sizeof(d), &sz);
	if (!b) { skMark("sk:base-not-found"); return; }
	static const uint8_t prol[20] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55,
		0x41, 0x54, 0x53, 0x48, 0x83, 0xEC, 0x48, 0x48, 0x89, 0x55
	};
	const volatile uint8_t *t = (const volatile uint8_t *)(uintptr_t)(b + 0x39BE8ULL);
	bool ok = true;
	for (unsigned i = 0; i < sizeof(prol); i++) {
		if (t[i] != prol[i]) { ok = false; break; }
	}
	if (ok) { gI2SearchMap = b + 0x39BE8ULL; skMark("sk:ok"); return; }
	// El offset del KDK no coincide (collection distinta): buscar la funcion por prologo dentro
	// del __TEXT del kext cargado. Solo se acepta un match unico.
	if (sz > 0x10000ULL && sz < 0x4000000ULL) {
		const uint8_t *p = (const uint8_t *)(uintptr_t)b;
		const uint8_t *end = p + sz - sizeof(prol);
		unsigned hits = 0;
		uint64_t found = 0;
		for (const uint8_t *q = p; q < end; q++) {
			if (q[0] != prol[0]) continue;
			bool m = true;
			for (unsigned i = 1; i < sizeof(prol); i++) {
				if (q[i] != prol[i]) { m = false; break; }
			}
			if (!m) continue;
			hits++;
			found = (uint64_t)(uintptr_t)q;
			if (hits > 1) break;
		}
		if (hits == 1) { gI2SearchMap = found; skMark("sk:ok-scan"); return; }
		skMark(hits ? "sk:scan-multi" : "sk:scan-none");
		return;
	}
	skMark("sk:prol-mismatch");
}

static void glTryInstallLastProbe(void)
{
	if (gGlProbe2Done) return;
	gGlProbe2Done = 1;
	glInitSearchFix();
	if (gI2SearchMap) {
		uint64_t i2 = gI2SearchMap - 0x39BE8ULL;
		static const uint8_t sAlloc[12] = {
			0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54
		};
		gI2AllocCont = i2 + 0x392A2ULL + 12;
		char dbg2[128];
		gAlHookState = rcePatchJump(i2 + 0x392A2ULL, sAlloc, 12,
		                            (void *)(uintptr_t)&rceI2Alloc, dbg2, sizeof(dbg2)) ? 1 : 2;
		mvSummary();
	}
	{
		uint64_t x5 = gRceCollBase + kX5000Vmaddr;
		static const uint8_t sMv[12] = {
			0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54
		};
		static const uint8_t sAg[12] = {
			0x55, 0x48, 0x89, 0xE5, 0x53, 0x50, 0x8B, 0x5F, 0x10, 0xF6, 0xC3, 0x01
		};
		char d3[128], d4[128];
		gMvCont = x5 + 0x3A56CULL + 12;
		gAgCont = x5 + 0x3AA7AULL + 12;
		bool ok1 = rcePatchJump(x5 + 0x3A56CULL, sMv, 12, (void *)(uintptr_t)&rceMvHook, d3, sizeof(d3));
		bool ok2 = rcePatchJump(x5 + 0x3AA7AULL, sAg, 12, (void *)(uintptr_t)&rceAgHook, d4, sizeof(d4));
		gMvHookState = (ok1 && ok2) ? 1 : 2;
		char d5[128];
		gInitCont = x5 + 0x3A3C2ULL;
		gInitHookState = rcePatchEntryAbs(x5 + 0x3A3B4ULL, (void *)(uintptr_t)&rceInitHook,
		                              d5, sizeof(d5)) ? 1 : 2;
		mvSummary();
	}
	static const uint8_t sProl[12] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54
	};
	static const uint8_t sMapMem[12] = {
		0x48, 0x8B, 0x06, 0x48, 0x8B, 0x80, 0x38, 0x01, 0x00, 0x00, 0x48, 0x89
	};
	char d[128];
	// (a) AMDAccelResource::addToChannel (X5000): dice si el data buffer se agrega al canal.
	if (gGlAddChTarget)
		gGlP2AcOk = rcePatchJump(gGlAddChTarget, sProl, 12, (void *)(uintptr_t)&rceGlAddCh, d, sizeof(d)) ? 1 : 0;
	// (b) dispatch de mapMemory de X6000 (el override real): dice si el mapeo se PIDE.
	uint64_t x6 = findKextBaseLoose("AMDRadeonX6000", d, sizeof(d));
	if (x6)
		gGlP2MxOk = rcePatchJump(x6 + 0x49FDDULL, sMapMem, 12, (void *)(uintptr_t)&rceGlMapMem2, d, sizeof(d)) ? 1 : 0;
	if (!gGlP2MxOk) snprintf(gGlP2MxDbg, sizeof(gGlP2MxDbg), "%s", d);
}

// ---------------------------------------------------------------------------
// v10: quien asigna/commitea los mapeos del task.
//   AMDAccelTask::remapMappings        0x38BBA (cuerpo en 0x38BC7, cont 0x38BD3):
//     reasigna los mapeos del task cuando el VM context esta listo; en la ENTRADA ya chequea
//     [task+0x268]&1 y si esta en 0 se vuelve sin hacer nada (0x38BBA..0x38BC1).
//   AMDAccelMemoryMap::commitIntoGPUPageTable 0x3A6F6 (cont 0x3A702): el que llama a mapVA.
//     Gate propio: mgr=[map+0x90]; si ([mgr+0x268]&1)==0 salta a 0x3A79B y NO mapea nada,
//     en silencio. El VA del mapeo esta en [map+0x98] y los flags en [map+0x138]&0x10.
// Hipotesis del boot v9: el mapeo del token/fence (VA base 0x400000000, 0x20000) se commitea
// con el gate en 0 (VM context no listo) y nunca se reintenta => pagina sin mapear.
// ---------------------------------------------------------------------------
extern "C" uint64_t gGlRemapCont, gGlCommitCont;
uint64_t gGlRemapCont, gGlCommitCont;
extern "C" uint64_t rceGlRemapOrig(void *task);
extern "C" uint64_t rceGlCommitOrig(void *map);
extern "C" uint64_t rceGlRemap(void *task);
extern "C" uint64_t rceGlCommit(void *map);

__asm__(
	".text\n"
	".globl _rceGlRemapOrig\n"
	"_rceGlRemapOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %r13\n"
	"	pushq %r12\n"
	"	jmpq *_gGlRemapCont(%rip)\n"
	".globl _rceGlCommitOrig\n"
	"_rceGlCommitOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %r13\n"
	"	pushq %r12\n"
	"	jmpq *_gGlCommitCont(%rip)\n");

extern "C" uint64_t rceGlRemap(void *task)
{
	unsigned n = ++gGlRemapAll;
	if (n <= 24) {
		char b[128];
		snprintf(b, sizeof(b), "RM p=%d task=%llx gate=%d", proc_selfpid(),
		         (unsigned long long)(uintptr_t)task,
		         (task && (*(volatile uint8_t *)((uint8_t *)task + 0x268) & 1)) ? 1 : 0);
		glMark(b);
	}
	return rceGlRemapOrig(task);
}

// ---------------------------------------------------------------------------
// v13 (FIX): commit diferido de los mapeos que se saltearon por gate.
//
// Evidencia de los boots v9-v11: los mapeos de recursos del task GL (0x400020000+) se commitean y
// se mapean bien, pero la PRIMERA asignacion del task (0x400000000..0x40001FFFF, donde el CP
// escribe el fence en +0x1000) nunca queda mapeada. En el commit de la base de otro proceso
// (p=386) se vio gate=0: commitIntoGPUPageTable (0x3A6F6) chequea [mgr+0x268]&1 y si esta en 0
// hace `je 0x3A79B` => se vuelve SIN mapear y nadie lo reintenta (la via updateGPUPageTable
// 0x3A95E nunca corre: upd=0). El flag se pone en 1 en AMDAccelTask::init (0x38374) cuando el VM
// context ya existe, o sea DESPUES del primer commit del data buffer.
//
// Fix: registrar los commits de la base salteados (gate=0) y, cuando llega un commit con gate=1
// del MISMO task (los recursos, mismo contexto y map todavia vivo), reintentar el commit original
// de los pendientes. El reintento re-chequea el gate: es idempotente y no mapea nada si el map ya
// estaba resuelto.
// ---------------------------------------------------------------------------
#define GL_PEND_MAX 16
static uint64_t gGlPendMap[GL_PEND_MAX];
static uint64_t gGlPendMgr[GL_PEND_MAX];
static uint64_t gGlPendT0[GL_PEND_MAX];      // mach_absolute_time del registro (ventana de seguridad)
static unsigned gGlPendTries[GL_PEND_MAX];
static volatile unsigned gGlPendN;

static void glPendRecord(uint64_t map, uint64_t mgr)
{
	for (unsigned i = 0; i < gGlPendN && i < GL_PEND_MAX; i++)
		if (gGlPendMap[i] == map) return;
	if (gGlPendN >= GL_PEND_MAX) return;
	unsigned i = gGlPendN++;
	gGlPendMap[i] = map;
	gGlPendMgr[i] = mgr;
	gGlPendT0[i] = mach_absolute_time();
	gGlPendTries[i] = 0;
}

static void glPendRetry(uint64_t mgr)
{
	if (!gRetryCommits) return;      // v28: retry desactivado por default
	unsigned n = gGlPendN;
	if (n > GL_PEND_MAX) n = GL_PEND_MAX;
	for (unsigned i = 0; i < n; i++) {
		if (!gGlPendMap[i] || gGlPendMgr[i] != mgr) continue;
		if (gGlPendTries[i] >= 4) { gGlPendMap[i] = 0; continue; }
		// ventana de 5 s: no reintentar maps que puedan haberse liberado
		if ((mach_absolute_time() - gGlPendT0[i]) / 1000000000ULL > 5) { gGlPendMap[i] = 0; continue; }
		gGlPendTries[i]++;
		uint64_t m = gGlPendMap[i];
		rceGlCommitOrig((void *)(uintptr_t)m);          // re-ejecuta el commit original
		uint64_t mgr2 = *(uint64_t *)((uint8_t *)(uintptr_t)m + 0x90);
		int g2 = (mgr2 && (*(volatile uint8_t *)((uintptr_t)mgr2 + 0x268) & 1)) ? 1 : 0;
		char b[140];
		snprintf(b, sizeof(b), "RT p=%d map=%llx g=%d t=%u", proc_selfpid(),
		         (unsigned long long)m, g2, gGlPendTries[i]);
		cmMark(b);
		if (!g2) gGlPendMap[i] = 0;                     // gate apagado => resuelto
	}
}

// ---------------------------------------------------------------------------
// v17 (FIX): el mapa del "shadow/token" del contexto GL (primera asignacion del task, VA
// 0x400000000..+0x20000, donde el CP escribe el fence en +0x1000) queda SIN mapear: su
// commitIntoGPUPageTable corre cuando el gate del task ([task+0x268]&1) todavia esta en 0 y nadie
// lo reintenta => VM protection fault en gltest2/Preview (VMID del task GL, VMID 8).
// El mapa SI esta registrado en la lista del task (el driver lo crea al paginar el recurso): por
// eso se puede encontrar con IOAccelTask::searchMapForGPUVirtualAddress y commitearlo cuando el
// gate ya esta prendido (primer commit real de un recurso del mismo task).
// Todo validado antes de llamar: prologo verificado, task con vptr de la collection.
// ---------------------------------------------------------------------------
#define GL_SK_MAX 8
static uint64_t gGlSkTask[GL_SK_MAX];
static unsigned gGlSkTries[GL_SK_MAX];
static volatile unsigned gGlSkN;

static void glFixTokenMap(uint64_t map, uint64_t task, int gate)
{
	if (!gate || !map || !task || !gI2SearchMap || !gRceCollBase) return;
	if (task < 0xFFFFFF8000000000ULL || task >= 0xFFFFFFFFF0000000ULL) return;
	// El task tiene que ser un objeto C++ real: vptr = AMDAccelTask (X5000) o IOAccelTask (IOAccelF2).
	// Asi nunca se camina una lista con un puntero que no sea un task.
	uint64_t vptr = *(volatile uint64_t *)(uintptr_t)task;
	uint64_t vtX5 = gRceCollBase + kX5000Vmaddr + 0x2324B8ULL + 0x10ULL;   // AMDAccelTask
	uint64_t vtI2 = gI2SearchMap - 0x39BE8ULL + 0x7A9B8ULL + 0x10ULL;      // IOAccelTask
	if (vptr != vtX5 && vptr != vtI2) {
		static int once;
		if (!once) {
			once = 1;
			char b[150];
			snprintf(b, sizeof(b), "SK skip task=%llx vt=%llx x5=%llx i2=%llx",
			         (unsigned long long)task, (unsigned long long)vptr,
			         (unsigned long long)vtX5, (unsigned long long)vtI2);
			skMark(b);
		}
		return;
	}
	unsigned slot = GL_SK_MAX;
	for (unsigned i = 0; i < gGlSkN && i < GL_SK_MAX; i++)
		if (gGlSkTask[i] == task) { slot = i; break; }
	if (slot == GL_SK_MAX) {
		if (gGlSkN >= GL_SK_MAX) return;
		slot = gGlSkN++;
		gGlSkTask[slot] = task;
		gGlSkTries[slot] = 0;
	}
	if (gGlSkTries[slot] >= 4) return;
	gGlSkTries[slot]++;
	typedef bool (*sk_fn)(void *, uint64_t, void **);
	uint64_t mapva = *(volatile uint64_t *)((uint8_t *)map + 0x98);
	// v22: maps capturados en initWithVidMemoryOptions/assignGPUVirtualAddress (los reales de X5000)
	{
		char ab[140];
		uint64_t vu = (gRceCollBase ? (gRceCollBase + kX5000Vmaddr + 0x232DC0ULL + 0x10ULL) : 0);
		for (unsigned i = 0; i < gMvN && i < MV_MAX; i++) {
			if (gMvTask[i] != task || !gMvMap[i]) continue;
			uint64_t m = gMvMap[i];
			if (!pmap_find_phys(kernel_pmap, m)) continue;   // v31: pagina liberada (UAF 09:29)
			uint64_t mva = *(volatile uint64_t *)((uint8_t *)(uintptr_t)m + 0x98);
			if (mva < 0x400000000ULL || mva >= 0x400020000ULL) continue;
			if (mva == mapva) continue;
			gMv2Commits++;                                   // v31: match crudo (sin vptr)
			if (vu && *(volatile uint64_t *)(uintptr_t)m != vu) continue;
			mvPin(m, task, mva);       // v29: pin inmediato (aca el task esta vivo)
			if (gRetryCommits) rceGlCommitOrig((void *)(uintptr_t)m);
			mvSummary();
		}
	}
	// v21: antes de buscar, probar los maps CAPTURADOS al asignarse (IOAccelTask::allocate): ahi
	// no hay que adivinar nada, el puntero y el task son los reales.
	{
		char ab[130];
		for (unsigned i = 0; i < gAlN && i < GL_AL_MAX; i++) {
			if (gAlTask[i] != task || !gAlMap[i]) continue;
			uint64_t m = gAlMap[i];
			if (!pmap_find_phys(kernel_pmap, m)) continue;   // v31
			uint64_t mva = *(volatile uint64_t *)((uint8_t *)(uintptr_t)m + 0x98);
			if (mva < 0x400000000ULL || mva >= 0x400020000ULL) continue;
			if (mva == mapva) continue;
			snprintf(ab, sizeof(ab), "AL2 p=%d m=%llx va=%llx commit", proc_selfpid(),
			         (unsigned long long)m, (unsigned long long)mva);
			skMark(ab);
			if (gRetryCommits) rceGlCommitOrig((void *)(uintptr_t)m);
		}
	}
	sk_fn search = (sk_fn)(uintptr_t)gI2SearchMap;
	char b[190];
	// v20: test del propio search con un VA que SI tiene map (el que se esta commiteando).
	if (gGlSkTries[slot] == 1) {
		void *self = nullptr;
		bool sok = search((void *)(uintptr_t)task, mapva, &self);
		snprintf(b, sizeof(b), "SU p=%d va=%llx ok=%u m=%llx", proc_selfpid(),
		         (unsigned long long)mapva, sok ? 1u : 0u, (unsigned long long)(uintptr_t)self);
		skMark(b);
		// v20: buffer de sombra del GL (el candidato real al VA base 0x400000000)
		uint64_t sh = *(volatile uint64_t *)((uint8_t *)(uintptr_t)task + 0xAE0);
		if (sh < 0xFFFFFF8000000000ULL || sh >= 0xFFFFFFFFF0000000ULL) {
			snprintf(b, sizeof(b), "SB p=%d sh=%llx (no ptr)", proc_selfpid(),
			         (unsigned long long)sh);
			skMark(b);
		} else if (!pmap_find_phys(kernel_pmap, sh)) {
			snprintf(b, sizeof(b), "SB p=%d sh=%llx dead", proc_selfpid(),
			         (unsigned long long)sh);
			skMark(b);
		} else {
			uint64_t sk = *(volatile uint8_t *)((uint8_t *)(uintptr_t)sh + 0x14);
			uint64_t f40 = *(volatile uint64_t *)((uint8_t *)(uintptr_t)sh + 0x40);
			uint64_t f68 = *(volatile uint64_t *)((uint8_t *)(uintptr_t)sh + 0x68);
			snprintf(b, sizeof(b), "SB p=%d sh=%llx k=%llx f40=%llx f68=%llx",
			         proc_selfpid(), (unsigned long long)sh, (unsigned long long)sk,
			         (unsigned long long)f40, (unsigned long long)f68);
			skMark(b);
			// si f40/f68 apunta a un AMDAccelMemoryMap real, mostrar su VA
			uint64_t vm = gRceCollBase + kX5000Vmaddr + 0x232DC0ULL + 0x10ULL;
			uint64_t cs[2] = { f40, f68 };
			for (unsigned i = 0; i < 2; i++) {
				uint64_t o = cs[i];
				if (o < 0xFFFFFF8000000000ULL || o >= 0xFFFFFFFFF0000000ULL) continue;
				if (!pmap_find_phys(kernel_pmap, o)) continue;   // v31
				uint64_t ovt = *(volatile uint64_t *)(uintptr_t)o;
				if (ovt != vm) continue;
				uint64_t mva = *(volatile uint64_t *)((uint8_t *)(uintptr_t)o + 0x98);
				uint64_t mmg = *(volatile uint64_t *)((uint8_t *)(uintptr_t)o + 0x90);
				unsigned masg = (unsigned)(*(volatile uint8_t *)((uint8_t *)(uintptr_t)o + 0x10) & 1);
				snprintf(b, sizeof(b), "SM p=%d i=%u o=%llx va=%llx t=%llx asg=%u", proc_selfpid(),
				         i, (unsigned long long)o, (unsigned long long)mva,
				         (unsigned long long)mmg, masg);
				skMark(b);
				// si es un map de ESTE task con VA en el hueco base => mapearlo
				if (mva >= 0x400000000ULL && mva < 0x400020000ULL && mmg == task && masg) {
					if (gRetryCommits) rceGlCommitOrig((void *)(uintptr_t)o);
					snprintf(b, sizeof(b), "SK2 p=%d sb m=%llx committed", proc_selfpid(),
					         (unsigned long long)o);
					skMark(b);
				}
			}
		}
	}
	static const uint64_t cand[4] = {
		0x400000000ULL, 0x400001000ULL, 0x400008000ULL, 0x400010000ULL
	};
	for (unsigned c = 0; c < 4; c++) {
		void *m2 = nullptr;
		bool ok = search((void *)(uintptr_t)task, cand[c], &m2);
		if (!ok || !m2) {
			if (gGlSkTries[slot] == 1) {
				snprintf(b, sizeof(b), "SK p=%d va=%llx nf", proc_selfpid(),
				         (unsigned long long)cand[c]);
				skMark(b);
			}
			continue;
		}
		uint64_t va2 = *(volatile uint64_t *)((uint8_t *)m2 + 0x98);
		uint64_t t2  = *(volatile uint64_t *)((uint8_t *)m2 + 0x90);
		unsigned asg = (unsigned)(*(volatile uint8_t *)((uint8_t *)m2 + 0x10) & 1);
		snprintf(b, sizeof(b), "SK p=%d va=%llx m=%llx va2=%llx t2=%llx asg=%u",
		         proc_selfpid(), (unsigned long long)cand[c],
		         (unsigned long long)(uintptr_t)m2, (unsigned long long)va2,
		         (unsigned long long)t2, asg);
		skMark(b);
		if ((uint64_t)(uintptr_t)m2 == map) continue;
		if (va2 != cand[c] || t2 != task || !asg) continue;
		if (gRetryCommits) rceGlCommitOrig(m2);   // mapea el shadow/token en el page table del task
		snprintf(b, sizeof(b), "SK2 p=%d m=%llx committed", proc_selfpid(),
		         (unsigned long long)(uintptr_t)m2);
		skMark(b);
		break;
	}
}

extern "C" uint64_t rceGlCommit(void *map)
{
	unsigned n = ++gGlCommitAll;
	(void)n;
	unsigned sq = __sync_fetch_and_add(&gRceSeq, 1) + 1;   // v43: secuencia global
	uint64_t mgr = map ? *(uint64_t *)((uint8_t *)map + 0x90) : 0;
	uint64_t va  = map ? *(uint64_t *)((uint8_t *)map + 0x98) : 0;
	uint32_t fl  = map ? (*(uint32_t *)((uint8_t *)map + 0x138)) & 0x10u : 0;
	// v19: BUG de precedencia (v13-v18): `*(uint8_t*)mgr + 0x268` desreferenciaba y despues sumaba
	// (leia el byte bajo del vptr del task, siempre 0 => gate SIEMPRE 0). Por eso ni el retry de
	// v13 ni el fix de v17 corrieron nunca: todas las lineas CF de todos los boots decian gate=0.
	int gate = (mgr && (*(volatile uint8_t *)((uintptr_t)mgr + 0x268) & 1)) ? 1 : 0;
	// v35: contar si el commit de un map recien preparado entra a este hook y con que gate.
	if (map) {
		for (unsigned k = 0; k < gGlPrepMapN && k < 8; k++) {
			if (gGlPrepMaps[k] == (uint64_t)(uintptr_t)map) {
				gGlPrepCommitN++;
				if (gate) gGlPrepCommitG1++; else gGlPrepCommitG0++;
				break;
			}
		}
	}
	int pid = proc_selfpid();
	if (map) {
		char b[160];
		// v13b: el fix solo corre armado (>=60 s) y para procesos cliente. WindowServer (201) y
		// kernel (0) quedan afuera: el arranque/escritorio no ve ningun cambio.
		if (gGlFixArmed && pid != 201 && pid != 0) {
			if (gate) glPendRetry(mgr);
			else if (va < 0x400020000ULL) glPendRecord((uint64_t)(uintptr_t)map, mgr);
		}
		// v12: el PRIMER commit de cada proceso (CF). Si el primer commit del pid de gltest2 es el
		// token (va=0x400000000), el map existe y hay que ver el gate; si el primero es un recurso
		// (va>=0x400020000), el commit del token nunca se intento.
		if (cmFirstPid(pid)) {
			snprintf(b, sizeof(b), "CF p=%d va=%llx fl=%x gate=%d", pid,
			         (unsigned long long)va, (unsigned)fl, gate);
			cmMark(b);
		}
		// La base del task (token/fence) y los commits que SI mapean (gate=1) en la base.
		if (va == 0x400000000ULL || (va < 0x400020000ULL && gate)) {
			snprintf(b, sizeof(b), "CM p=%d va=%llx fl=%x gate=%d sq=%u", pid,
			         (unsigned long long)va, (unsigned)fl, gate, sq);
			cmMark(b);
		}
		// v42: perfil de un commit BUENO (gate=1, base) para comparar campos con los nuestros.
		if (gate && va < 0x400020000ULL && gGlGcmN < 12) {
			uint64_t m10 = *(volatile uint32_t *)((uint8_t *)map + 0x10);
			uint64_t m18 = *(volatile uint64_t *)((uint8_t *)map + 0x18);
			uint64_t m20 = *(volatile uint64_t *)((uint8_t *)map + 0x20);
			uint64_t m88 = *(volatile uint64_t *)((uint8_t *)map + 0x88);
			uint64_t ln = 0;
			if (gRceCollBase)
				ln = ((uint64_t (*)(void *))(uintptr_t)(gRceCollBase + kX5000Vmaddr + 0x3A69EULL))((void *)map);
			// v43 (E5): 4 lecturas de solo lectura para separar H3 (VMID) y H4 (atributos)
			// comparando este commit bueno con los MPD del hook de prepare.
			uint64_t m18c = 0, ctx = 0, b0 = 0;
			unsigned v0 = 0, v1 = 0;
			if (m18 && pmap_find_phys(kernel_pmap, (uintptr_t)m18))
				m18c = *(volatile uint32_t *)(uintptr_t)(m18 + 0xc);
			if (mgr && pmap_find_phys(kernel_pmap, (uintptr_t)mgr)) {
				ctx = *(volatile uint64_t *)(uintptr_t)(mgr + 0x260);
				if (ctx && pmap_find_phys(kernel_pmap, (uintptr_t)ctx)) {
					b0 = *(volatile uint64_t *)(uintptr_t)(ctx + 0xf8);
					v0 = *(volatile uint32_t *)(uintptr_t)(ctx + 0x118);
					v1 = *(volatile uint32_t *)(uintptr_t)(ctx + 0x11C);
				}
			}
			gGlGcmN++;
			snprintf(b, sizeof(b),
			         "GCM p=%d va=%llx fl=%llx m10=%llx m18=%llx m20=%llx m88=%llx len=%llx sq=%u v0=%u v1=%u m18c=%llx b0=%llx",
			         pid, (unsigned long long)va, (unsigned long long)fl,
			         (unsigned long long)m10, (unsigned long long)m18,
			         (unsigned long long)m20, (unsigned long long)m88,
			         (unsigned long long)ln, sq, v0, v1,
			         (unsigned long long)m18c, (unsigned long long)b0);
			cmMark(b);
		}
	}
	uint64_t ret = rceGlCommitOrig(map);
	// v17: con el page table del task ya operativo (gate=1), mapear el shadow/token que se salteo.
	if (map && gGlFixArmed && pid != 201 && pid != 0 && gate) {
		glFixTokenMap((uint64_t)(uintptr_t)map, mgr, gate);
	}
	return ret;
}

// ---------------------------------------------------------------------------
// v43: hook de ENTRADA de AMDAccelMemoryMap::prepare (0x3A622).
// Prologo stock (12 B) verificado en el KDK:
//   55 48 89 e5 53 50 48 89 fb f6 47 10
//   push rbp; mov rbp,rsp; push rbx; push rax; mov rdi,rbx; testb $1,0x10(%rdi)  ; wired?
// El byte 12 NO cae en limite de instruccion (el testb ocupa 9..12), asi que la
// continuacion es 0x3A62F (el `jne 0x3A658`) y el trampolin replica antes el testb: los
// flags con los que corre la continuacion son los mismos que en el stock.
// El `jmp *0x148(%rax)` del final del stock salta a la base IOAccelMemoryMap::prepare;
// como nuestro hook llega por `call`, el ret de la base prepare vuelve a ESTE hook => el
// trabajo de post (medicion y limpieza del bit) es posible sin tocar nada mas.
// ---------------------------------------------------------------------------
extern "C" uint64_t rceMpPrepOrig(void *map);
extern "C" uint8_t rceMpPrep(void *map);

__asm__(
	".text\n"
	".globl _rceMpPrepOrig\n"
	"_rceMpPrepOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %rbx\n"
	"	pushq %rax\n"
	"	movq %rdi, %rbx\n"
	"	testb $1, 0x10(%rdi)\n"
	"	jmpq *_gMpPrepCont(%rip)\n");

extern "C" uint8_t rceMpPrep(void *map)
{
	unsigned sq = __sync_fetch_and_add(&gRceSeq, 1) + 1;
	uint32_t m10 = 0;
	uint32_t p110a = 0;                    // v48 (D3 §3): base de Δ[map+0x110] para hbi
	int p110ok = 0;
	uint64_t mgr = 0, fl = 0, va = 0, sz = 0, m18 = 0;
	int seteo = 0, tgt = 0, tslot = -1;   // tgt/tslot = el map CUBRE la pagina del fence (F4)
	unsigned slot = MD_MAP_MAX;
	if (!map) return (uint8_t)rceMpPrepOrig(map);   // prepare(NULL) revienta igual que el stock
	gMdHits++;
	m10 = *(volatile uint32_t *)((uint8_t *)map + 0x10);
	if (!pmap_find_phys(kernel_pmap, (uintptr_t)map) ||
	    *(volatile uint64_t *)(uintptr_t)map != gMdMapVt) {
		gMdSkipVt++;                              // no es un AMDAccelMemoryMap vivo
	} else {
		mgr = *(volatile uint64_t *)((uint8_t *)map + 0x90);
		fl  = *(volatile uint64_t *)((uint8_t *)map + 0x138);
		va  = *(volatile uint64_t *)((uint8_t *)map + 0x98);
		sz  = *(volatile uint64_t *)((uint8_t *)map + 0x80);
		m18 = *(volatile uint64_t *)((uint8_t *)map + 0x18);
		int pidl = proc_selfpid();
		if (!mgr || !pmap_find_phys(kernel_pmap, (uintptr_t)mgr)) {
			gMdSkipVt++;                          // task inexistente: no se toca nada
		} else if (!(*(volatile uint8_t *)(uintptr_t)(mgr + 0x268) & 1)) {
			gMdSkipGate++;                        // gate=0: sin VM context, no hay PTE que instalar
		} else if ((fl & 0x10ULL) == 0) {
			gMdSkipRw++;                          // read-only/display: nunca (panic stock 12:25)
		} else if (va < 0x400000000ULL || va >= 0x400020000ULL) {
			gMdSkipVa++;                          // fuera de la ventana del data buffer GL
		} else if (!m18 || !pmap_find_phys(kernel_pmap, (uintptr_t)m18)) {
			gMdSkipVt++;                          // IOAccelMemory ausente/muerto
		} else if (!sz || va + sz < va || va + sz <= 0x400000000ULL) {
			gMdSkipVa++;                          // no cubre la pagina del fence
		} else if (pidl == 201 && !gMapDirty201) {
			gMdSkipPid++;                         // WindowServer excluido por defecto
		} else {
			tgt = (va <= kGlProbeVa && va + sz > kGlProbeVa) ? 1 : 0;
			// v48 (D3 §3): base del testigo de instalacion del hook-bit (update_pte hace +0x110++).
			p110a = *(volatile uint32_t *)((uint8_t *)map + 0x110);
			p110ok = 1;
			for (unsigned i = 0; i < gMdMapN && i < MD_MAP_MAX; i++)
				if (gMdMap[i] == (uint64_t)(uintptr_t)map) { slot = i; break; }
			if (slot == MD_MAP_MAX) {
				if (gMdMapN >= MD_MAP_MAX) gMdSkipCap++;   // tope: <=16 maps distintos
				else {
					slot = gMdMapN;
					gMdMap[slot] = (uint64_t)(uintptr_t)map;
					gMdMapSets[slot] = 0;
					gMdMapLog[slot] = 0;
					gMdMapN++;
				}
			}
			if (slot != MD_MAP_MAX) {
				if (!gMdMapLog[slot]) {
					gMdMapLog[slot] = 1;                // MP: una linea por map (<=16)
					char mb[240];
					snprintf(mb, sizeof(mb),
					         "MP sq=%u p=%d m=%llx va=%llx sz=%llx gw=%u gate=1 w=%u m10=%llx pre=%u m18=%llx m18c=%llx",
					         sq, pidl, (unsigned long long)(uintptr_t)map,
					         (unsigned long long)va, (unsigned long long)sz,
					         (unsigned)(fl & 0x10ULL), (unsigned)(m10 & 1u),
					         (unsigned long long)m10, (m10 & 0x400u) ? 1u : 0u,
					         (unsigned long long)m18,
					         (unsigned long long)*(volatile uint32_t *)(uintptr_t)(m18 + 0xc));
					mdMark(mb);
				}
				if (tgt) {                     // F4: ficha sticky por pid del map del fence
					tslot = mdTgtSlot(pidl, (uint64_t)(uintptr_t)map);
					if (tslot >= 0) {
						gMdTgt[tslot].va = va; gMdTgt[tslot].sz = sz;
						gMdTgt[tslot].m10 = m10;
						gMdTgt[tslot].m18c = *(volatile uint32_t *)(uintptr_t)(m18 + 0xc);
						mdTgtMark(tslot, (m10 & 0x400u) ? 1 : 0);
					}
				}
				if ((m10 & 0x400u) != 0) {
					gMdMapT[slot] = mach_absolute_time();   // liveness para el refresco blindado
					gMdPre++;                          // IOAccelF2 ya marco dirty: no-op
				} else if (!gMapDirtyHookBit) {
					// v48 (D3 §3): default ON con el master (era el comportamiento v43); el hook
					// sigue observando (MP/MPD, filtros, contadores y ficha) en ambos modos y
					// -rceMapDirtyNoHookBit recupera la v47 (read-only).
					gMdMapT[slot] = mach_absolute_time();
					gMdSkipHb++;
				} else {
					// v48 (D3 §3): throttle 20 ms por map (reusa gMdMapT[slot]) y cupos
					// 4096 sets por map / 20000 por boot. La UNICA escritura sigue siendo
					// [map+0x10] |= 0x400 (nada mas), como v43.
					uint64_t nowp = mach_absolute_time();
					uint64_t lastp = gMdMapT[slot];
					if (lastp && nowp > lastp && nowp - lastp < 20000000ULL) {
						gMdHbT++;                  // throttle del map
					} else if (gMdMapSets[slot] >= 4096 || gMdSets >= 20000) {
						gMdHbC++;                  // cupo por map / por boot
						gMdSkipCap++;
					} else {
						gMdMapT[slot] = nowp;
						*(volatile uint32_t *)((uint8_t *)map + 0x10) = m10 | 0x400u;
						gMdMapSets[slot]++;
						gMdSets++;
						gMdHbs++;
						seteo = 1;
					}
				}
			}
		}
	}
	// ---- original (trampolin): prepare corre SIEMPRE -------------------------------
	unsigned mv0 = gGlMapAll, ud0 = gGlUpdN;
	uint8_t r = (uint8_t)rceMpPrepOrig(map);
	// v46 (F3/R3): la medicion post corre SIEMPRE que el map siga vivo, no solo cuando el hook
	// marco el bit: con -rceMapDirtyHookBit off (default) el hook es read-only y aun asi debe
	// emitir MPD y alimentar la ficha (D2 §4.3), registrando set=0.
	if (map && pmap_find_phys(kernel_pmap, (uintptr_t)map) &&
	    *(volatile uint64_t *)(uintptr_t)map == gMdMapVt) {
		unsigned mvd = gGlMapAll - mv0, udd = gGlUpdN - ud0;
		uint32_t m10b = *(volatile uint32_t *)((uint8_t *)map + 0x10);
		// v48 (D3 §3): hbi = instalados, medidos por Δ[map+0x110] (update_pte lo incrementa).
		uint32_t p110b = p110ok ? *(volatile uint32_t *)((uint8_t *)map + 0x110) : 0;
		unsigned dm110h = (p110ok && p110b > p110a) ? (p110b - p110a) : 0;
		if (seteo && dm110h) gMdHbi++;
		unsigned inst = 0, setf = seteo ? 1u : 0u;
		if (!seteo) {
			gMdObs++;                              // read-only: el hook solo observa este prepare
			inst = 0;
		} else if (m10b & 0x400u) {
			// La base prepare NO consumio el bit (early-out): se apaga para no dejar un
			// "dirty" rancio que otro prepare pueda consumir con la memoria ya no wired.
			*(volatile uint32_t *)((uint8_t *)map + 0x10) = m10b & ~0x400u;
			gMdNoInst++;
		} else {
			gMdInst++;                             // el camino natural lo consumio
			inst = 1;
		}
		uint64_t ctx = 0, b0 = 0, b1 = 0, fx = 0;
		unsigned v0 = 0, v1 = 0;
		if (mgr && pmap_find_phys(kernel_pmap, (uintptr_t)mgr)) {
			ctx = *(volatile uint64_t *)(uintptr_t)(mgr + 0x260);
			if (ctx && pmap_find_phys(kernel_pmap, (uintptr_t)ctx)) {
				b0 = *(volatile uint64_t *)(uintptr_t)(ctx + 0xf8);   // bloque del VMPT (H2)
				b1 = *(volatile uint64_t *)(uintptr_t)(ctx + 0x100);  // asignacion de bloque (H2)
				fx = *(volatile uint64_t *)(uintptr_t)(ctx + 0x108);  // flags efectivos
				v0 = *(volatile uint32_t *)(uintptr_t)(ctx + 0x118);  // VMID hub0 (H3)
				v1 = *(volatile uint32_t *)(uintptr_t)(ctx + 0x11C);  // VMID hub1
			}
		}
		char db[300];
		snprintf(db, sizeof(db),
		         "MPD sq=%u m=%llx set=%u inst=%u mv=%u ud=%u m10=%llx b0=%llx b1=%llx fx=%llx v0=%u v1=%u",
		         sq, (unsigned long long)(uintptr_t)map, setf, inst, mvd, udd,
		         (unsigned long long)m10b, (unsigned long long)b0, (unsigned long long)b1,
		         (unsigned long long)fx, v0, v1);
		mdMarkP(db);
		if (tgt) mdTgtPost(tslot, setf, inst, mvd, udd, b0, b1, fx, v0, v1, dm110h);  // F4: ficha del fence
	}
	return r;
}

// ---------------------------------------------------------------------------
// v46 (repair t14 / R3 F1-F7): escalera de identificacion del map del fence + ancla por submit.
// Endurecimientos respecto de v45:
//  - F1: mdRsOkTask() valida el TASK (rango + pmap + vptr AMDAccelTask/IOAccelTask + gate) antes de
//    fijarlo en T1, antes de T2/T3/T4 y dentro de mdRsOkMap; sin eso, un pin/ring obsoleto podia
//    llegar a searchMapForGPUVirtualAddress() o a [task+0x268] sobre memoria reciclada => panic.
//  - F2: mdRsMapLive() revalida pmap_find_phys(map) + vptr ANTES del OR/llamada a rceMpPrepOrig y
//    ANTES/DESPUES de cada lectura post (+0x10, +0x110, +0x18). Si falla, no-op contado y se sale.
//  - F6: cache negativa por pid (20 ms) antes de T1-T4: en P2 no se repite la escalera por submit.
//  - F7: se descarta el candidato cuya ventana CRUZA 0x400020000 (podria ser un map del lote de
//    Apple que empieza en la base): rqx, y P8/P12 lo recogen como control.
// ---------------------------------------------------------------------------
// 0 = sirve; 1 = map/task puntero invalido (rango/pmap/vptr del map); 2 = task invalido (mdRsOkTask);
// 3 = gate=0 o mgr != task; 4 = map no escribible (fl&0x10=0); 5 = la ventana no cubre 0x400001000;
// 6 = la ventana cruza 0x400020000 (posible map del lote); 7 = [map+0x18] ausente/muerto.
static unsigned mdRsOkTask(uint64_t task)
{
	if (!task) return 1;
	if (task < 0xFFFFFF8000000000ULL || task >= 0xFFFFFFFFF0000000ULL) return 1;
	if (!gRceCollBase) return 1;
	if (!pmap_find_phys(kernel_pmap, (uintptr_t)task)) return 1;
	uint64_t vptr = *(volatile uint64_t *)(uintptr_t)task;
	uint64_t vtX5 = gRceCollBase + kX5000Vmaddr + 0x2324B8ULL + 0x10ULL;              // AMDAccelTask
	uint64_t vtI2 = gI2SearchMap ? (gI2SearchMap - 0x39BE8ULL + 0x7A9B8ULL + 0x10ULL) : 0;  // IOAccelTask
	if (vptr != vtX5 && (!vtI2 || vptr != vtI2)) return 2;                             // no es un task
	if (!(*(volatile uint8_t *)(uintptr_t)(task + 0x268) & 1)) return 3;               // gate=0
	return 0;
}
// F2: el map sigue siendo un AMDAccelMemoryMap vivo (pmap + vptr). Se usa ANTES de cada acceso al
// map en el camino forzado; la validacion de la escalera es una foto y el prepare puede dormir.
static int mdRsMapLive(uint64_t map)
{
	if (!map || map < 0xFFFFFF8000000000ULL || map >= 0xFFFFFFFFF0000000ULL) return 0;
	if (!pmap_find_phys(kernel_pmap, (uintptr_t)map)) return 0;
	return *(volatile uint64_t *)(uintptr_t)map == gMdMapVt ? 1 : 0;
}
static unsigned mdRsOkMap(uint64_t map, uint64_t task, uint64_t *vaOut, uint64_t *szOut)
{
	if (!map || !task) return 1;
	if (map < 0xFFFFFF8000000000ULL || map >= 0xFFFFFFFFF0000000ULL) return 1;
	if (!mdRsMapLive(map)) return 1;                                     // no es AMDAccelMemoryMap
	unsigned tw = mdRsOkTask(task);
	if (tw) return 2;                                                    // task no valido / sin gate
	if (*(volatile uint64_t *)((uint8_t *)map + 0x90) != task) return 3;  // mgr == task
	if ((*(volatile uint64_t *)((uint8_t *)map + 0x138) & 0x10ULL) == 0) return 4;
	uint64_t va = *(volatile uint64_t *)((uint8_t *)map + 0x98);
	uint64_t sz = *(volatile uint64_t *)((uint8_t *)map + 0x80);
	if (!sz) sz = 0x1000;
	if (va > kGlProbeVa || va + sz <= kGlProbeVa || va + sz < va) return 5;
	// v47 (R4-F2): el cruce de 0x400020000 NO se descarta por defecto? Si, pero con escape: un map
	// que cubre el fence y se extiende a la zona de recursos puede ser el unico util (A2 §13.iv),
	// asi que -rceMapDirtyCross lo admite. Sin el flag se rechaza (rqx) porque podria ser del lote.
	if (!gMapDirtyCross && va + sz > 0x400020000ULL) return 6;
	uint64_t m18 = *(volatile uint64_t *)((uint8_t *)map + 0x18);
	if (!m18 || !pmap_find_phys(kernel_pmap, (uintptr_t)m18)) return 7;
	if (vaOut) *vaOut = va;
	if (szOut) *szOut = sz;
	return 0;
}

// v48 (D3 §2): filtro del BARRIDO. Mismos requisitos que mdRsOkMap (map/task vivos, mgr == task,
// fl&0x10, [map+0x18] vivo) pero en vez de exigir que la ventana cubra kGlProbeVa acepta
// CUALQUIER VA dentro del data buffer [0x400000000, 0x400020000) con va+sz dentro; el unico cruce
// admitido es el que -rceMapDirtyCross habilita (misma semantica que mdRsOkMap, codigo 6).
// Codigos (los mismos de mdRsOkMap): 1 map/task invalido, 2 task invalido, 3 gate=0 o mgr != task,
// 4 map no escribible, 5 ventana fuera del data buffer, 6 cruza 0x400020000 sin -rceMapDirtyCross,
// 7 [map+0x18] ausente/muerto. mdRsOkMap (la del fence) NO se toca.
static unsigned mdRsOkMapWin(uint64_t map, uint64_t task, uint64_t *vaOut, uint64_t *szOut)
{
	if (!map || !task) return 1;
	if (map < 0xFFFFFF8000000000ULL || map >= 0xFFFFFFFFF0000000ULL) return 1;
	if (!mdRsMapLive(map)) return 1;                                     // no es AMDAccelMemoryMap
	unsigned tw = mdRsOkTask(task);
	if (tw) return 2;                                                    // task no valido / sin gate
	if (*(volatile uint64_t *)((uint8_t *)map + 0x90) != task) return 3;  // mgr == task
	if ((*(volatile uint64_t *)((uint8_t *)map + 0x138) & 0x10ULL) == 0) return 4;
	uint64_t va = *(volatile uint64_t *)((uint8_t *)map + 0x98);
	uint64_t sz = *(volatile uint64_t *)((uint8_t *)map + 0x80);
	if (!sz) sz = 0x1000;
	uint64_t end = va + sz;
	// D3 §2: cualquier VA de la ventana del data buffer, no solo la del fence.
	if (va < 0x400000000ULL || va >= 0x400020000ULL) return 5;
	if (end < va || end <= 0x400000000ULL) return 5;
	if (!gMapDirtyCross && end > 0x400020000ULL) return 6;
	uint64_t m18 = *(volatile uint64_t *)((uint8_t *)map + 0x18);
	if (!m18 || !pmap_find_phys(kernel_pmap, (uintptr_t)m18)) return 7;
	if (vaOut) *vaOut = va;
	if (szOut) *szOut = sz;
	return 0;
}

// F6: cache negativa por pid (20 ms) para no repetir T1-T4 en cada submit cuando no hay map.
#define MD_RS_NEG 4
static struct { int used; int pid; uint64_t t; } gMdRsNeg[MD_RS_NEG];
static int mdRsNegHit(int pid)
{
	uint64_t now = mach_absolute_time();
	for (int i = 0; i < MD_RS_NEG; i++)
		if (gMdRsNeg[i].used && gMdRsNeg[i].pid == pid)
			return (now > gMdRsNeg[i].t && now - gMdRsNeg[i].t < 20000000ULL) ? 1 : 0;
	return 0;
}
static void mdRsNegRecord(int pid)
{
	uint64_t now = mach_absolute_time();
	int slot = -1;
	for (int i = 0; i < MD_RS_NEG; i++)
		if (gMdRsNeg[i].used && gMdRsNeg[i].pid == pid) { slot = i; break; }
	if (slot < 0)
		for (int i = 0; i < MD_RS_NEG; i++)
			if (!gMdRsNeg[i].used) { slot = i; break; }
	if (slot < 0) {
		slot = 0;
		for (int i = 1; i < MD_RS_NEG; i++)
			if (gMdRsNeg[i].t < gMdRsNeg[slot].t) slot = i;
	}
	gMdRsNeg[slot].used = 1;
	gMdRsNeg[slot].pid = pid;
	gMdRsNeg[slot].t = now;
}

// Devuelve slot+1 de la cache (o -1). Escalera T1 pins -> T2 ring de init -> T3 alloc -> T4 search.
static int mdRsFind(int pid, uint64_t *taskOut, uint64_t *mapOut, uint64_t *vaOut, uint64_t *szOut)
{
	for (int i = 0; i < MD_RS_MAX; i++) {                 // cache: revalidar barato
		if (!gMdRsTgt[i].used || gMdRsTgt[i].pid != pid) continue;
		if (mdRsOkMap(gMdRsTgt[i].map, gMdRsTgt[i].task, vaOut, szOut) == 0) {
			*taskOut = gMdRsTgt[i].task;
			*mapOut = gMdRsTgt[i].map;
			return i + 1;
		}
		gMdRsTgt[i].used = 0;                             // murio: repetir la escalera
	}
	uint64_t task = 0, map = 0;
	unsigned pins = gMvPinN > 8 ? 8 : gMvPinN;
	for (unsigned k = 0; k < pins; k++)                    // T1: task por pid (F1: con vptr/gate)
		if (gMvPinPid[k] == pid && mdRsOkTask(gMvPinTask[k]) == 0) { task = gMvPinTask[k]; break; }
	if (task) {                                           // T1: map del fence entre los pins del pid
		for (unsigned k = 0; k < pins; k++) {
			if (gMvPinPid[k] != pid || gMvPinTask[k] != task) continue;
			if (mdRsOkMap(gMvPinMap[k], task, vaOut, szOut) != 0) continue;
			if (map) { gMdRsDup++; break; }               // aliasing: se fuerza solo el primero
			map = gMvPinMap[k];
		}
	}
	if (!map && task && mdRsOkTask(task) == 0) {          // T2: ring de init (gMvMap/gMvTask)
		unsigned n = gMvN > MV_MAX ? MV_MAX : gMvN;
		for (unsigned k = 0; k < n; k++) {
			if (gMvTask[k] != task) continue;
			if (mdRsOkMap(gMvMap[k], task, vaOut, szOut) != 0) continue;
			map = gMvMap[k];
			break;
		}
	}
	if (!map && task && mdRsOkTask(task) == 0) {          // T3: maps de allocate (gAlMap/gAlTask)
		for (unsigned k = 0; k < gAlN && k < GL_AL_MAX; k++) {
			if (gAlTask[k] != task) continue;
			if (mdRsOkMap(gAlMap[k], task, vaOut, szOut) != 0) continue;
			map = gAlMap[k];
			break;
		}
	}
	if (!map && task && gI2SearchMap && mdRsOkTask(task) == 0) {   // T4: searchMapForGPUVirtualAddress
		typedef bool (*rs_search_fn)(void *, uint64_t, void **);
		rs_search_fn search = (rs_search_fn)(uintptr_t)gI2SearchMap;
		void *cand = nullptr;
		if (search((void *)(uintptr_t)task, kGlProbeVa, &cand) && cand) {
			uint64_t cm = (uint64_t)(uintptr_t)cand;
			if (mdRsOkMap(cm, task, vaOut, szOut) == 0) map = cm;
		}
	}
	if (!map || !task) return -1;
	int slot = -1;
	for (int i = 0; i < MD_RS_MAX; i++)
		if (!gMdRsTgt[i].used) { slot = i; break; }
	if (slot < 0) {
		slot = 0;
		for (int i = 1; i < MD_RS_MAX; i++)
			if (gMdRsTgt[i].t < gMdRsTgt[slot].t) slot = i;
	}
	gMdRsTgt[slot].used = 1;
	gMdRsTgt[slot].pid = pid;
	gMdRsTgt[slot].task = task;
	gMdRsTgt[slot].map = map;
	gMdRsTgt[slot].t = mach_absolute_time();
	gMdRsTgt[slot].n = 0;
	gMdRsTgt[slot].forced = 0;
	// v47 (R4-F4): slot nuevo/reutilizado => nada del map anterior sobrevive (ctx de la sonda,
	// throttle del primer forzado, etc.).
	gMdRsTgt[slot].ctx = 0;
	gMdRsTgt[slot].va = 0;
	gMdRsTgt[slot].sz = 0;
	gMdRsTgt[slot].last = 0;
	*taskOut = task;
	*mapOut = map;
	return slot + 1;
}

// v48 (D3 §2): n= de la ficha de un map forzado por el BARRIDO. El ancla lo tiene en
// gMdRsTgt[pi].n; el barrido no ocupa slot de esa cache, asi que su n vive en gMdSw[].
static unsigned mdSwCount(uint64_t map)
{
	for (int i = 0; i < MD_SW_MAX; i++)
		if (gMdSw[i].map == map) return gMdSw[i].n;
	return 0;
}

// v48 (D3 §2): la mecanica del forzado de v47, EXTRAIDA a un helper con fuente:
//   src=1 = ancla del fence (mismos contadores/ficha que v47) · src=2 = barrido (swf/swi, ficha src=2).
// La secuencia es exactamente la de v47: RMW 0x400 -> rceMpPrepOrig -> 2.a llamada si el bit sigue ->
// limpieza defensiva -> inst por Δ[map+0x110] -> ficha sticky. Cada acceso al map va precedido de
// mdRsMapLive(); si el map dejo de ser valido se corta sin leer/escribir nada y se cuenta. No se toma
// referencia del map: se documenta el argumento de vida en la bitacora (el task esta vivo con
// gate=1, somos su propio hilo en process_ResourceList y la ventana entre revalidacion y uso es de
// pocas instrucciones; en cambio llamar a map->vt[0x20] (retain) dentro del hook seria una llamada
// virtual no verificada, justo lo que D1 §4.3 prohibe).
static void mdRsForceMap(int pi, int pid, uint64_t task, uint64_t map, uint64_t va, uint64_t sz,
                         unsigned sq, int src)
{
	unsigned pre = 0, set = 0, r1 = 0, r2 = 0, r2c = 0, noinst = 0;
	uint32_t m10 = 0, c0 = 0, p110 = 0;
	// v48c (repair R8/B1): la revalidacion final usa el filtro de la FUENTE. El ancla (src=1) exige
	// que la ventana cubra kGlProbeVa (mdRsOkMap); el barrido (src=2) acepta cualquier VA de la
	// ventana (mdRsOkMapWin). Antes se usaba mdRsOkMap para ambos: todo map del barrido con VA >
	// 0x400001000 salia sin forzar Y SIN CONTADOR (sw>0 con swf=swi=swc=swq=swp=0).
	// mdRsOkMapWin/mdRsOkMap ya validan map/task/vptr/fl&0x10/m18: en src=2 NO se repiten esas
	// llamadas caras; en src=1 se conserva la doble revalidacion de v47 (F1/F2).
	if (src == 2) {
		if (mdRsOkMapWin(map, task, nullptr, nullptr) != 0) { gMdRsSwQ++; return; }
	} else {
		unsigned why = mdRsOkMap(map, task, nullptr, nullptr);   // F1/F2: revalidacion final
		if (why) {
			gMdRsQ++;
			if (why == 1) gMdRsQvt++; else if (why == 2) gMdRsQvt++;
			else if (why == 3) gMdRsQg++; else if (why == 4) gMdRsQw++;
			else if (why == 5) gMdRsQva++; else if (why == 6) gMdRsQx++;
			else gMdRsQm18++;
			return;
		}
		if (!mdRsMapLive(map) || mdRsOkTask(task) != 0) return;
	}
	m10  = *(volatile uint32_t *)((uint8_t *)map + 0x10);
	c0   = *(volatile uint32_t *)((uint8_t *)map + 0xc);
	p110 = *(volatile uint32_t *)((uint8_t *)map + 0x110);
	pre = (m10 & 0x400u) ? 1u : 0u;
	if (!pre) {
		*(volatile uint32_t *)((uint8_t *)map + 0x10) = m10 | 0x400u;
		set = 1;
	}
	unsigned mv0 = gGlMapAll, ud0 = gGlUpdN;
	r1 = (unsigned)(uint8_t)rceMpPrepOrig((void *)(uintptr_t)map);
	if (!mdRsMapLive(map)) { if (src == 1) gMdRsNP++; return; }   // F2: no leer el bit de un map muerto
	if (*(volatile uint32_t *)((uint8_t *)map + 0x10) & 0x400u) {
		// A4 §1: el camino FRIO (wiring) vuelve sin mirar 0x400; la segunda llamada ya es tibia.
		r2 = (unsigned)(uint8_t)rceMpPrepOrig((void *)(uintptr_t)map);
		r2c = 1;
		if (!mdRsMapLive(map)) { if (src == 1) gMdRsNP++; return; }   // F2
		if (*(volatile uint32_t *)((uint8_t *)map + 0x10) & 0x400u) {
			*(volatile uint32_t *)((uint8_t *)map + 0x10) = *(volatile uint32_t *)((uint8_t *)map + 0x10) & ~0x400u;
			noinst = 1;
		}
	}
	if (!mdRsMapLive(map)) { if (src == 1) gMdRsNP++; return; }   // F2: antes de p110/m18
	uint32_t p110b = *(volatile uint32_t *)((uint8_t *)map + 0x110);
	unsigned dm110 = p110b - p110;                             // testigo real: update_pte hace map+0x110++
	if (dm110 > 64) dm110 = 64;
	unsigned inst = noinst ? 0u : (dm110 ? 1u : 0u);
	unsigned mv = gGlMapAll - mv0, ud = gGlUpdN - ud0, rlast = r2c ? r2 : r1;
	// v48 (D3 §2/§4): los contadores del ancla (rf/r2/ri/rn/rp) no se mezclan con los del barrido
	// (swf/swi): P4 se sigue leyendo con rf/ri y L1 con swf/swi.
	if (src == 1) {
		if (!r1 || (r2c && !r2)) gMdRsP++;                     // prepare devolvio 0
		if (r2c) gMdRsR2++;
		if (inst) gMdRsI++; else gMdRsNP++;
		gMdRsF++;
	} else {
		gMdRsSwF++;
		if (inst) gMdRsSwI++;
	}
	// ---- contexto (H2/H3/H4) ---------------------------------------------------------------
	uint64_t ctx = 0, b0 = 0, b1 = 0, fx = 0, m18c = 0;
	unsigned v0 = 0, v1 = 0;
	if (mdRsOkTask(task) == 0) {
		ctx = *(volatile uint64_t *)(uintptr_t)(task + 0x260);
		if (ctx && !pmap_find_phys(kernel_pmap, (uintptr_t)ctx)) ctx = 0;
		if (ctx) {
			b0 = *(volatile uint64_t *)(uintptr_t)(ctx + 0xf8);
			b1 = *(volatile uint64_t *)(uintptr_t)(ctx + 0x100);
			fx = *(volatile uint64_t *)(uintptr_t)(ctx + 0x108);
			v0 = *(volatile uint32_t *)(uintptr_t)(ctx + 0x118);
			v1 = *(volatile uint32_t *)(uintptr_t)(ctx + 0x11C);
		}
		if (pi >= 0 && pi < MD_RS_MAX) {
			gMdRsTgt[pi].ctx = ctx;
			gMdRsTgt[pi].va = va;
			gMdRsTgt[pi].sz = sz;
		}
	}
	{
		uint64_t m18 = *(volatile uint64_t *)((uint8_t *)map + 0x18);
		if (m18 && pmap_find_phys(kernel_pmap, (uintptr_t)m18))
			m18c = *(volatile uint32_t *)(uintptr_t)(m18 + 0xc);
	}
	int ts = mdTgtSlot(pid, map);
	if (ts >= 0) {
		gMdTgt[ts].src = src;          // v47 (R4-F1): 1 = ancla · v48: 2 = barrido
		gMdTgt[ts].anchor_done = 1;    // y el hook ya no puede pisarla
		gMdTgt[ts].ctx = ctx;          // v49d (D4 §3): ctx para la sonda PTE de las fichas del barrido
		gMdTgt[ts].va = va; gMdTgt[ts].sz = sz;
		gMdTgt[ts].m10 = m10;
		gMdTgt[ts].m18c = m18c;
		// rs = forzados del boot de la MISMA fuente (ancla o barrido); n = forzados de este map.
		gMdTgt[ts].rs = (src == 1) ? gMdRsF : gMdRsSwF;
		gMdTgt[ts].n  = (pi >= 0 && pi < MD_RS_MAX) ? gMdRsTgt[pi].n : mdSwCount(map);
		gMdTgt[ts].r  = rlast;
		gMdTgt[ts].pre = pre;
		gMdTgt[ts].set = set;
		gMdTgt[ts].inst = inst;
		gMdTgt[ts].mv = mv; gMdTgt[ts].ud = ud;
		gMdTgt[ts].dm110 = dm110;
		gMdTgt[ts].w = (unsigned)(m10 & 1u);
		gMdTgt[ts].c0 = c0;
		gMdTgt[ts].b0 = b0; gMdTgt[ts].b1 = b1; gMdTgt[ts].fx = fx;
		gMdTgt[ts].v0 = v0; gMdTgt[ts].v1 = v1;
		gMdTgt[ts].t = mach_absolute_time();
		gMdTDirty = 1;
	}
	unsigned nn = (pi >= 0 && pi < MD_RS_MAX) ? gMdRsTgt[pi].n : mdSwCount(map);
	if (src == 1 && (nn <= 1 || (nn % 64) == 0)) {             // MPF: 1 por map y cada 64 (ancla)
		char fb[300];
		snprintf(fb, sizeof(fb),
		         "MPF sq=%u p=%d m=%llx va=%llx c0=%u w=%u pre=%u set=%u r1=%u r2=%u inst=%u mv=%u ud=%u dm110=%u",
		         sq, pid, (unsigned long long)map, (unsigned long long)va, c0,
		         (unsigned)(m10 & 1u), pre, set, r1, r2, inst, mv, ud, dm110);
		mdMarkP(fb);
	}
}

// v48 (D3 §2): el forzado del FENCE conserva este nombre y entra al helper con src=1 (la secuencia
// y los contadores son exactamente los de v47).
static void mdRsForce(int ti, int pid, uint64_t task, uint64_t map, uint64_t va, uint64_t sz, unsigned sq)
{
	mdRsForceMap(ti, pid, task, map, va, sz, sq, 1);
}

// ---------------------------------------------------------------------------
// v48 (D3 §2): L1 — BARRIDO por pins en el ancla.
// Con la task del cliente ya identificada (slot > 0), recorre los pins de ESE pid y fuerza
// 0x400 + prepare sobre cada map cuya ventana caiga dentro del data buffer y que NUNCA se haya
// preparado ([map+0xc] == 0). No toca los maps del lote de Apple (batchMemoryMapPrepare los saltea
// con getPrepareCount != 0, A3 §2): de ahi la guarda c0 != 0 (swp). Dedupe contra el map del fence
// y contra lo ya visto en este submit; throttle de 20 ms POR MAP (gMdSw, LRU de 8) y caps
// 8 maps/submit · 512 por map · 4096 por boot. No llama mapVA / commitIntoGPUPageTable /
// beginVMPTUpdate / prepare-por-entry ni escribe NVRAM (invariantes de v45 §4.3); la mecanica es
// mdRsForceMap(..., src=2).
// ---------------------------------------------------------------------------
static void mdRsSweep(int pid, uint64_t task, uint64_t fenceMap, unsigned sq)
{
	// v49d (D4 §2): snapshot de pins del barrido (k=1). Rate-limit 1/s por pid y <=4/boot; solo
	// memoria, NUNCA NVRAM (lo publica accFlushThread).
	mdPinSnap(pid, task, 1);
	unsigned pins = gMvPinN > 8 ? 8 : gMvPinN;
	uint64_t seen[8];
	unsigned nseen = 0, maps = 0;
	for (unsigned k = 0; k < pins && maps < 8; k++) {
		if (gMvPinPid[k] != pid) continue;
		gMdRsSw++;                                  // pin del cliente evaluado
		uint64_t map = gMvPinMap[k];
		if (!map || map == fenceMap) continue;      // dedupe contra el map del fence
		int dup = 0;
		for (unsigned j = 0; j < nseen; j++)
			if (seen[j] == map) { dup = 1; break; }
		if (dup) continue;                          // dedupe local (<=8 por submit)
		if (nseen < 8) seen[nseen++] = map;
		uint64_t va = 0, sz = 0;
		if (mdRsOkMapWin(map, task, &va, &sz) != 0) { gMdRsSwQ++; continue; }   // filtro nuevo
		// A3 §2: [map+0xc] != 0 => Apple ya lo preparo (o esta en el lote): no se toca.
		if (*(volatile uint32_t *)((uint8_t *)map + 0xc) != 0) { gMdRsSwP++; continue; }
		int s = -1;
		for (int i = 0; i < MD_SW_MAX; i++)
			if (gMdSw[i].map == map) { s = i; break; }
		if (s < 0) {
			for (int i = 0; i < MD_SW_MAX; i++)
				if (!gMdSw[i].map) { s = i; break; }
			if (s < 0) {                            // LRU: el map con t mas viejo
				s = 0;
				for (int i = 1; i < MD_SW_MAX; i++)
					if (gMdSw[i].t < gMdSw[s].t) s = i;
			}
			gMdSw[s].map = map; gMdSw[s].t = 0; gMdSw[s].n = 0;
		}
		uint64_t now = mach_absolute_time();
		if (gMdSw[s].t && now > gMdSw[s].t && now - gMdSw[s].t < 20000000ULL) {
			gMdRsSwC++;                             // throttle 20 ms por map
			continue;
		}
		if (gMdSw[s].n >= 512 || gMdRsSwF >= 4096) { gMdRsSwC++; continue; }   // caps por map / por boot
		gMdSw[s].t = now;
		gMdSw[s].n++;
		maps++;
		mdRsForceMap(-1, pid, task, map, va, sz, sq, 2);
	}
}

// v48b (D3 §2.bis, L1b): task del cliente desde los pins SIN exigir un map que cubra el fence.
// Es la pieza que en v47 dejaba afuera a un cliente con pins/task pero sin map del fence (938):
// `mdRsFind` devuelve -1 porque busca el map del fence, no porque falte el task.
// Mismo criterio que T1: el primer pin del pid cuyo task pasa mdRsOkTask (rango + pmap + vptr + gate).
static uint64_t mdRsPinTask(int pid)
{
	unsigned pins = gMvPinN > 8 ? 8 : gMvPinN;
	for (unsigned k = 0; k < pins; k++)
		if (gMvPinPid[k] == pid && mdRsOkTask(gMvPinTask[k]) == 0) return gMvPinTask[k];
	return 0;
}

// v48b (D3 §2.bis): corre el barrido SIN map de fence (fenceMap = 0: no hay nada contra que
// deduplicar, y la ficha resultante es src=2 como cualquier map del barrido; no hay ficha del
// fence que tocar). Cuenta `swn`. Devuelve 1 si el barrido quedo diferido por su PROPIO
// throttle/cupo (swc avanzo y no hubo ningun forzado), para que el llamador lo cuente como `rd`.
static int mdRsSweepNoFence(int pid, uint64_t task, unsigned sq)
{
	unsigned swf0 = gMdRsSwF, swc0 = gMdRsSwC;
	gMdRsBusy = 1;
	mdRsSweep(pid, task, 0, sq);
	gMdRsBusy = 0;
	gMdRsSwN++;
	return (gMdRsSwF == swf0 && gMdRsSwC != swc0) ? 1 : 0;
}

extern "C" uint64_t rceMdRsOrig(void *self, void *stream);
extern "C" uint64_t rceMdRs(void *self, void *stream);

__asm__(
	".text\n"
	".globl _rceMdRsOrig\n"
	"_rceMdRsOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %r13\n"
	"	pushq %r12\n"
	"	jmpq *_gMdRsCont(%rip)\n");

extern "C" uint64_t rceMdRs(void *self, void *stream)
{
	unsigned sq = __sync_fetch_and_add(&gRceSeq, 1) + 1;
	gMdRsN++;
	int pid = proc_selfpid();
	if (gMdRsN <= 4 || (gMdRsN & 255) == 0) {
		char mb[190];
		snprintf(mb, sizeof(mb), "MPS sq=%u p=%d self=%llx st=%llx n=%u",
		         sq, pid, (unsigned long long)(uintptr_t)self,
		         (unsigned long long)(uintptr_t)stream, gMdRsN);
		mdMark(mb);
	}
	if (gMdRsBusy) return rceMdRsOrig(self, stream);          // reentrancia: garantia barata
	if (pid <= 1 || (pid == 201 && !gMapDirty201)) {
		gMdRsNoPid++;
		return rceMdRsOrig(self, stream);
	}
	if (mdRsNegHit(pid)) {                                    // F6: no repetir T1-T4 en cada submit
		// v48b (D3 §2.bis): con el barrido habilitado la cache negativa NO se come L1b. Se intenta
		// el barrido con el task de los pins (escalera barata: <=8 pins, sin T2/T4) y no se refresca
		// la cache si hubo task. Con el barrido apagado el comportamiento es exactamente el de v47.
		if (!gMapDirtySweep) {
			gMdRsD++;
			return rceMdRsOrig(self, stream);
		}
		uint64_t t1 = mdRsPinTask(pid);
		if (!t1) {                                        // sin task: mismo P2 que v47 (se refresca)
			gMdRsT0++;
			mdRsNegRecord(pid);
			return rceMdRsOrig(self, stream);
		}
		if (mdRsSweepNoFence(pid, t1, sq)) gMdRsD++;      // solo si el barrido quedo diferido
		return rceMdRsOrig(self, stream);
	}
	uint64_t task = 0, map = 0, va = 0, sz = 0;
	int slot = mdRsFind(pid, &task, &map, &va, &sz);
	if (slot <= 0) {                                          // P2: no hay map/task para este pid
		// v49d (D4 §2): snapshot de pins en el camino rt0 (k=0), con el task de los pins si existe.
		uint64_t t1 = mdRsPinTask(pid);
		mdPinSnap(pid, t1, 0);
		// v48b (D3 §2.bis): L1b — no hay map del fence, pero puede haber task en los pins y maps
		// del cliente que nunca se prepararon. Se barre con ese task (`swn`) y no se registra la
		// cache negativa si hubo task (el cliente tiene trabajo pendiente, no es un P2 ciego).
		if (gMapDirtySweep && t1) {
			if (mdRsSweepNoFence(pid, t1, sq)) gMdRsD++;
			return rceMdRsOrig(self, stream);
		}
		gMdRsT0++;
		mdRsNegRecord(pid);
		return rceMdRsOrig(self, stream);
	}
	uint64_t t0 = mach_absolute_time();
	int ti = slot - 1;
	if (gMdRsTgt[ti].last && t0 - gMdRsTgt[ti].last < 20000000ULL) {   // throttle 20 ms
		gMdRsD++;
		return rceMdRsOrig(self, stream);
	}
	if (gMdRsTgt[ti].forced >= 4096 || gMdRsF >= 20000) {              // caps por map / por boot
		gMdRsD++;
		return rceMdRsOrig(self, stream);
	}
	unsigned why = mdRsOkMap(map, task, &va, &sz);           // revalidacion final
	if (why) {
		gMdRsQ++;
		if (why == 1) gMdRsQvt++; else if (why == 2) gMdRsQvt++;
		else if (why == 3) gMdRsQg++; else if (why == 4) gMdRsQw++;
		else if (why == 5) gMdRsQva++; else if (why == 6) gMdRsQx++;
		else gMdRsQm18++;
		gMdRsTgt[ti].used = 0;
		mdRsNegRecord(pid);
		return rceMdRsOrig(self, stream);
	}
	gMdRsT++;
	gMdRsTgt[ti].last = t0;
	gMdRsTgt[ti].n++;
	gMdRsTgt[ti].forced++;
	gMdRsBusy = 1;
	mdRsForce(ti, pid, task, map, va, sz, sq);
	gMdRsBusy = 0;
	// v48 (D3 §2): L1 — barrido por pins DESPUES del forzado del fence, con slot > 0 y !gMdRsBusy.
	// Se toma gMdRsBusy durante el barrido por la misma garantia barata de reentrancia que usa el
	// forzado del fence (prepare no llama a process_ResourceList, pero el flag lo hace explicito).
	if (gMapDirtySweep && !gMdRsBusy) {
		gMdRsBusy = 1;
		mdRsSweep(pid, task, map, sq);
		gMdRsBusy = 0;
	}
	return rceMdRsOrig(self, stream);
}

// v45 (§5.3): sonda getVMPTE 0x57138, SOLO con -rceMapDirtyPte y SOLO desde accFlushThread.
// ABI de A4: u32 getVMPTE(ctl=ctx+0x98, level, va, u64* pVA, u64* pSize, u64* outPTEs, u32 max).
// No escribe, no toma el lock; el riesgo aceptado es una lectura rasgada.
// v49d (D4 §3): (a) contadores pten/pte0/ptec/pteerr + VA de control; (b) ademas de las fichas del
// ancla (que exigen map/task vivos), se sondean las fichas con ctx guardado (barrido/L1b, rt=0),
// validando SOLO el ctx (pmap+vptr): getVMPTE no toca el map y el map podria estar liberado.
static void mdRsPteProbe(void)
{
	if (!gMapDirtyPte || !gMapDirty || !gRceCollBase || !gMdMapVt) return;
	static unsigned calls;
	if (calls >= 8) return;
	uint64_t ctxVt = gRceCollBase + kX5000Vmaddr + 0x23EA28ULL + 0x10ULL;   // AMDHWVMContext
	typedef uint32_t (*rs_pte_fn)(void *, uint32_t, uint64_t, uint64_t *, uint64_t *, uint64_t *, uint32_t);
	rs_pte_fn getpte = (rs_pte_fn)(uintptr_t)(gRceCollBase + kX5000Vmaddr + 0x57138ULL);
	// v49d (D4 §3): VA de control commiteada por Apple en el MISMO ctx. El kext NO guarda un
	// "ultimo CM por pid" estructurado (solo la linea de texto CM en renoirlab-gl5), asi que el
	// control es esta VA FIJA (anotado en D4 §3); si nptec=0 no se puede concluir sobre H1.
	static const uint64_t kPteCtlVa = 0x400003000ULL;
	int done[MD_TGT_MAX];
	for (int i = 0; i < MD_TGT_MAX; i++) done[i] = 0;
	for (int i = 0; i < MD_RS_MAX; i++) {
		if (!gMdRsTgt[i].used) continue;
		uint64_t task = gMdRsTgt[i].task, map = gMdRsTgt[i].map;
		// v47 (R4-F4): el slot pudo reutilizarse; se valida task/map vivos y que el ctx siga siendo
		// el del task ([task+0x260]) antes de leer nada.
		if (mdRsOkTask(task) != 0 || !mdRsMapLive(map)) continue;
		uint64_t ctx = *(volatile uint64_t *)(uintptr_t)(task + 0x260);
		if (gMdRsTgt[i].ctx && gMdRsTgt[i].ctx != ctx) continue;   // ctx viejo: no publicar
		if (!ctx || ctx < 0xFFFFFF8000000000ULL || ctx >= 0xFFFFFFFFF0000000ULL) { gMdPteErr++; continue; }
		if (!pmap_find_phys(kernel_pmap, (uintptr_t)ctx)) { gMdPteErr++; continue; }
		if (*(volatile uint64_t *)(uintptr_t)ctx != ctxVt) { gMdPteErr++; continue; }
		uint64_t vaIO = kGlProbeVa, szIO = 0x1000, buf[4] = {0, 0, 0, 0};
		uint32_t n = getpte((void *)(uintptr_t)(ctx + 0x98), 0, kGlProbeVa, &vaIO, &szIO, buf, 4);
		gMdPteN++;
		if (n > 4) { gMdPteErr++; n = 4; }
		if (!n) gMdPte0++;
		// v49d: control en la misma ctx (D4 §3). ptec cuenta los controles con npte==0.
		uint64_t cva = kPteCtlVa, csz = 0x1000, cbuf[4] = {0, 0, 0, 0};
		uint32_t nc = getpte((void *)(uintptr_t)(ctx + 0x98), 0, kPteCtlVa, &cva, &csz, cbuf, 4);
		if (nc > 4) { gMdPteErr++; nc = 4; }
		gMdPteCtlVa = kPteCtlVa;
		gMdPteCtlLast = nc;
		if (!nc) gMdPteCtl++;
		// v47 (R4-F5): busqueda SOLO-lectura de la ficha y solo si la lleno el ancla.
		int ts = mdTgtFind(gMdRsTgt[i].pid, map);
		if (ts >= 0 && gMdTgt[ts].anchor_done) {
			gMdTgt[ts].pte = n ? buf[0] : 0;
			gMdTgt[ts].npte = n;
			gMdTgt[ts].vactl = kPteCtlVa;
			gMdTgt[ts].nptec = nc;
			gMdTgt[ts].ctx = ctx;
			gMdTDirty = 1;
			done[ts] = 1;
		}
		calls++;
		if (calls >= 8) break;
	}
	// v49d (D4 §3): fichas fuera de la cache del ancla (barrido/L1b, o rt=0 con ficha src=2).
	for (int c = 0; c < MD_TGT_MAX && calls < 8; c++) {
		if (!gMdTgt[c].used || done[c] || !gMdTgt[c].ctx) continue;
		uint64_t ctx = gMdTgt[c].ctx;
		if (ctx < 0xFFFFFF8000000000ULL || ctx >= 0xFFFFFFFFF0000000ULL) { gMdPteErr++; continue; }
		if (!pmap_find_phys(kernel_pmap, (uintptr_t)ctx)) { gMdPteErr++; continue; }
		if (*(volatile uint64_t *)(uintptr_t)ctx != ctxVt) { gMdPteErr++; continue; }
		uint64_t va = gMdTgt[c].va ? gMdTgt[c].va : kGlProbeVa;
		uint64_t vaIO = va, szIO = 0x1000, buf[4] = {0, 0, 0, 0};
		uint32_t n = getpte((void *)(uintptr_t)(ctx + 0x98), 0, va, &vaIO, &szIO, buf, 4);
		gMdPteN++;
		if (n > 4) { gMdPteErr++; n = 4; }
		if (!n) gMdPte0++;
		uint64_t cva = kPteCtlVa, csz = 0x1000, cbuf[4] = {0, 0, 0, 0};
		uint32_t nc = getpte((void *)(uintptr_t)(ctx + 0x98), 0, kPteCtlVa, &cva, &csz, cbuf, 4);
		if (nc > 4) { gMdPteErr++; nc = 4; }
		gMdPteCtlVa = kPteCtlVa;
		gMdPteCtlLast = nc;
		if (!nc) gMdPteCtl++;
		gMdTgt[c].pte = n ? buf[0] : 0;
		gMdTgt[c].npte = n;
		gMdTgt[c].vactl = kPteCtlVa;
		gMdTgt[c].nptec = nc;
		gMdTDirty = 1;
		calls++;
	}
}

static bool patchGlProbe(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	gRceCollBase = collectionBase;      // v17: el fix del shadow/token valida vptr contra esta base
	if (!gGlProbe) {
		snprintf(dbg, dbgLen, "probe:off");
		snprintf(gGlProbeInfo, sizeof(gGlProbeInfo), "%s", dbg);
		return true;
	}
	const uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t sMap[12] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54
	};
	static const uint8_t sUnmap[12] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x53, 0x48, 0x83, 0xEC
	};
	static const uint8_t sPte[12] = {
		0x55, 0x48, 0x89, 0xE5, 0x89, 0xC8, 0xC1, 0xE8, 0x02, 0x83, 0xE0, 0x02
	};
	static const uint8_t sUpdPte[12] = {
		0x48, 0x8B, 0x87, 0x90, 0x00, 0x00, 0x00, 0xF6, 0x80, 0x68, 0x02, 0x00
	};
	gGlMapCont = x + 0x569FCULL;
	gGlUnmapCont = x + 0x56E5CULL;   // despues del sub rsp,0x28 (13 B de prologo)
	gGlPteCont = x + 0x6EF3CULL;
	gGlVmidCont = x + 0x55F24ULL;
	gGlUpdPteCont = x + 0x3A96EULL;
	gGlDmaUpdCont = x + 0x56874ULL;
	gGlRemapCont = x + 0x38BD3ULL;    // v10: AMDAccelTask::remapMappings
	gGlCommitCont = x + 0x3A702ULL;   // v10: AMDAccelMemoryMap::commitIntoGPUPageTable
	gGlAddChTarget = x + 0x19124ULL;  // v14: AMDAccelResource::addToChannel
	gGlAddChCont = x + 0x19130ULL;    // v14: cont (push rbx; push rax; mov r15d,edx)
	char d[96];
	if (!rcePatchJump(x + 0x569F0ULL, sMap, 12, (void *)(uintptr_t)&rceGlMap, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "probe:FAIL mapVA %s", d);
		snprintf(gGlProbeInfo, sizeof(gGlProbeInfo), "%s", dbg); glMark(dbg); return false;
	}
	if (!rcePatchJump(x + 0x56E4FULL, sUnmap, 12, (void *)(uintptr_t)&rceGlUnmap, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "probe:FAIL unmapVA %s", d);
		snprintf(gGlProbeInfo, sizeof(gGlProbeInfo), "%s", dbg); glMark(dbg); return false;
	}
	if (!rcePatchJump(x + 0x6EF30ULL, sPte, 12, (void *)(uintptr_t)&rceGlPte, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "probe:FAIL getPTEValue %s", d);
		snprintf(gGlProbeInfo, sizeof(gGlProbeInfo), "%s", dbg); glMark(dbg); return false;
	}
	if (!rcePatchJump(x + 0x3A95EULL, sUpdPte, 12, (void *)(uintptr_t)&rceGlUpdPte, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "probe:FAIL updateGPUPageTable %s", d);
		snprintf(gGlProbeInfo, sizeof(gGlProbeInfo), "%s", dbg); glMark(dbg); return false;
	}
	if (!rcePatchJump(x + 0x56868ULL, sMap, 12, (void *)(uintptr_t)&rceGlDmaUpd, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "probe:FAIL dmaPTE %s", d);
		snprintf(gGlProbeInfo, sizeof(gGlProbeInfo), "%s", dbg); glMark(dbg); return false;
	}
	if (!rcePatchJump(x + 0x38BC7ULL, sMap, 12, (void *)(uintptr_t)&rceGlRemap, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "probe:FAIL remapMappings %s", d);
		snprintf(gGlProbeInfo, sizeof(gGlProbeInfo), "%s", dbg); glMark(dbg); return false;
	}
	if (!rcePatchJump(x + 0x3A6F6ULL, sMap, 12, (void *)(uintptr_t)&rceGlCommit, d, sizeof(d))) {
		snprintf(dbg, dbgLen, "probe:FAIL commitIntoGPUPageTable %s", d);
		snprintf(gGlProbeInfo, sizeof(gGlProbeInfo), "%s", dbg); glMark(dbg); return false;
	}
	// v9: el hook de mapMemory se instala DIFERIDO (uptime >= 60 s, desde accFlushThread), no aca.
	// En v7 se parcheaba en este punto (t=11 s, en pleno bring-up del acelerador) y ese boot murio
	// sin panic ni NVRAM. A los 60 s el start ya paso y el agent
	// todavia no corrio gltest2 (~90-100 s), asi que el log MM sigue sirviendo para el run de GL.
	if (gMapMemProbe) {
		gGlMapMemTarget = x + 0x4B7ABULL;
		gGlMapMemPending = 1;
	} else {
		gGlMapMemPending = 0;
	}
	if (gVmidProbe) {
		if (!rcePatchJump(x + 0x55F18ULL, sMap, 12, (void *)(uintptr_t)&rceGlVmid, d, sizeof(d))) {
			snprintf(dbg, dbgLen, "probe:FAIL assignVMID %s", d);
			snprintf(gGlProbeInfo, sizeof(gGlProbeInfo), "%s", dbg); glMark(dbg); return false;
		}
		// ficha 0013 (P1): getAssignedVMID 0x55fe4-0x55ff2 (15 B): los 12 B de parche caben
		// antes de 0x55ff4 (checkVMUpdated) y el wrapper retorna directo sin trampolin.
		// Sonda opcional: si falla se anota vmg:FAIL y no se abortan los demas hooks.
		static const uint8_t sVmidGet[12] = {
			0x55, 0x48, 0x89, 0xE5, 0x89, 0xF0, 0x8B, 0x84, 0x87, 0x18, 0x01, 0x00
		};
		char dg[96];
		if (rcePatchJump(x + 0x55FE4ULL, sVmidGet, 12, (void *)(uintptr_t)&rceGlVmidGet, dg, sizeof(dg))) {
			accMark("vmg:ok");
			glMark("vmid:get:ok");
		} else {
			char b[160];
			snprintf(b, sizeof(b), "vmg:FAIL %s", dg);
			accMark(b);
			snprintf(b, sizeof(b), "probe:FAIL getAssignedVMID %s", dg);
			glMark(b);
		}
	}
	// v43: hook de ENTRADA de AMDAccelMemoryMap::prepare (0x3A622, slot +0x138 del vtable
	// del map). Opt-in con -rceMapDirty; si la instalacion falla NO se aborta el resto de
	// los hooks (se loguea mapdirty:FAIL y el kext se comporta como "v41 sin hilo").
	gMdMapVt = x + 0x232DC0ULL + 0x10ULL;   // address point de __ZTV AMDAccelMemoryMap
	if (gMapDirty) {
		static const uint8_t sPrep[12] = {
			0x55, 0x48, 0x89, 0xE5, 0x53, 0x50, 0x48, 0x89, 0xFB, 0xF6, 0x47, 0x10
		};
		char dp[96];
		gMpPrepCont = x + 0x3A62FULL;       // el `jne 0x3A658` (limite de instruccion)
		if (rcePatchJump(x + 0x3A622ULL, sPrep, 12, (void *)(uintptr_t)&rceMpPrep, dp, sizeof(dp))) {
			gMdInstalled = 1;
			snprintf(gMdInstallDbg, sizeof(gMdInstallDbg), "%s", "ok");
			gMdNeedBanner = 1;
			glMark("mapdirty:ok on=1");
		} else {
			gMdInstalled = -1;
			snprintf(gMdInstallDbg, sizeof(gMdInstallDbg), "%s", "FAIL");
			gMdNeedBanner = 1;
			char b[160];
			snprintf(b, sizeof(b), "mapdirty:FAIL %s", dp);
			glMark(b);
		}
	} else {
		gMdInstalled = 0;
		snprintf(gMdInstallDbg, sizeof(gMdInstallDbg), "%s", "off");
		gMdNeedBanner = 1;
		glMark("mapdirty:off");
	}
	// v45 (D2 §2.4): ancla POR SUBMIT en AMDGFX9GLContext::process_ResourceList (0x3FF76).
	// Prologo stock = el mismo sMap de arriba (12 B); continuacion 0x3FF82 = push rbx.
	// -rceMapDirtyNoRS instala el master SIN el ancla (nivel de rollback 2 / control de P1-P2).
	gMdRsCont = 0;
	if (gMapDirty && !gMapDirtyNoRS) {
		static const uint8_t sRs[12] = {
			0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54
		};
		char dr[96];
		gMdRsCont = x + 0x3FF82ULL;        // push rbx (limite de instruccion)
		if (rcePatchJump(x + 0x3FF76ULL, sRs, 12, (void *)(uintptr_t)&rceMdRs, dr, sizeof(dr))) {
			gMdRsInstalled = 1;
			snprintf(gMdRsDbg, sizeof(gMdRsDbg), "%s", "ok");
			glMark("mapdirty:ok rs on=1");
		} else {
			gMdRsInstalled = -1;
			snprintf(gMdRsDbg, sizeof(gMdRsDbg), "%s", "FAIL");
			char b[170];
			snprintf(b, sizeof(b), "mapdirty:FAIL rs %s", dr);
			glMark(b);
		}
		gMdNeedBanner = 1;
	} else {
		gMdRsInstalled = 0;
		snprintf(gMdRsDbg, sizeof(gMdRsDbg), "%s", gMapDirty ? "nors" : "off");
	}
	snprintf(dbg, dbgLen, "probe:ok");
	snprintf(gGlProbeInfo, sizeof(gGlProbeInfo), "%s", dbg);
	glMark(gMapMemProbe ? "glmm:pending" : "glmm:off");
	glMark(dbg);
	return true;
}

// Instala el hook del dispatch de mapMemory (0x4B7AB) a uptime >= 60 s (v9). El stub emula los
// 12 B stock (mov rax,[rsi]; mov rax,[rax+0x138]) y llama al log antes de saltar al handler.
// Escape: -rceNoMapMemProbe (default ON desde v9, pero diferido).
static void glTryInstallMapMem(void)
{
	static const uint8_t sMapMem[12] = {
		0x48, 0x8B, 0x06, 0x48, 0x8B, 0x80, 0x38, 0x01, 0x00, 0x00, 0x48, 0x89
	};
	char d[96];
	gGlMapMemPending = 0;
	if (!gGlMapMemTarget) {
		glMark("glmm:FAIL notarget");
		return;
	}
	if (rcePatchJump(gGlMapMemTarget, sMapMem, 12, (void *)(uintptr_t)&rceGlMapMem, d, sizeof(d)))
		glMark("glmm:on@60s");
	else {
		char b[140];
		snprintf(b, sizeof(b), "glmm:FAIL %s", d);
		glMark(b);
	}
}

// ---------------------------------------------------------------------------
// Engine bring-up diagnostics (2026-12-08). With engines patched the whole system
// hangs and nothing reaches disk or NVRAM. Hook the four AMDHardware engine phases:
//   allocateHWEngines   0x6f870  (Vega10)   prologue 15 B, continue 0x6f87f
//   initializeHWEngines 0x72f10  (AMDHardware) prologue 13 B, continue 0x72f1d
//   powerUpHWEngines    0x73058             prologue 13 B, continue 0x73065
//   startHWEngines      0x73174             prologue 13 B, continue 0x73181
// allocate waits until uptime >= rceDelay=N seconds (default 0 = no wait), so the boot
// finishes and the log daemon is streaming before the GPU is touched. Every phase
// entry/exit goes to IOLog ("RenoirEnable: eng ...") and to gEngLog (NVRAM renoirlab-eng).
// ---------------------------------------------------------------------------
static uint64_t uptimeSeconds(void);
extern "C" uint64_t gEngAllocCont, gEngInitCont, gEngPwrCont, gEngStartCont;
uint64_t gEngAllocCont, gEngInitCont, gEngPwrCont, gEngStartCont;
extern "C" uint64_t rceEngAllocOrig(void *hw);
extern "C" uint64_t rceEngInitOrig(void *hw);
extern "C" uint64_t rceEngPwrOrig(void *hw);
extern "C" uint64_t rceEngStartOrig(void *hw);
__asm__(
	".text\n"
	".globl _rceEngAllocOrig\n"
	"_rceEngAllocOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r14\n"
	"	pushq %rbx\n"
	"	movq %rdi, %rbx\n"
	"	movl $0x340, %edi\n"
	"	jmpq *_gEngAllocCont(%rip)\n"
	".globl _rceEngInitOrig\n"
	"_rceEngInitOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %rbx\n"
	"	pushq %rax\n"
	"	movq %rdi, %rbx\n"
	"	jmpq *_gEngInitCont(%rip)\n"
	".globl _rceEngPwrOrig\n"
	"_rceEngPwrOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %rbx\n"
	"	pushq %rax\n"
	"	movq %rdi, %rbx\n"
	"	jmpq *_gEngPwrCont(%rip)\n"
	".globl _rceEngStartOrig\n"
	"_rceEngStartOrig:\n"
	"	pushq %rbp\n"
	"	movq %rsp, %rbp\n"
	"	pushq %r15\n"
	"	pushq %r14\n"
	"	pushq %rbx\n"
	"	pushq %rax\n"
	"	movq %rdi, %rbx\n"
	"	jmpq *_gEngStartCont(%rip)\n");

static uint32_t gEngDelay;          // rceDelay=N (seconds of uptime)
static char     gEngLog[256];
static size_t   gEngLogLen;
static volatile int gEngLogDirty;

static void engMark(const char *what, uint64_t r)
{
	accMark(what);
	unsigned long long t = (unsigned long long)uptimeSeconds();
	IOLog(RCE_TAG "eng %s t=%llus r=0x%llx\n", what, t, (unsigned long long)r);
	if (gEngLogLen < sizeof(gEngLog) - 1) {
		int n = snprintf(gEngLog + gEngLogLen, sizeof(gEngLog) - gEngLogLen,
		                 "%s@%llu:%llx;", what, t, (unsigned long long)r);
		if (n > 0) gEngLogLen = gEngLogLen + (size_t)n < sizeof(gEngLog) ? gEngLogLen + (size_t)n : sizeof(gEngLog) - 1;
	}
	gEngLogDirty = 1;
	// Persist synchronously: the system hangs before the heartbeat thread runs.
	putNvram("renoirlab-eng", gEngLog);
	syncNvram();
}

extern "C" uint64_t rceEngAlloc(void *hw)
{
	engMark("alloc-in", 0);
	if (gEngDelay) {
		while (uptimeSeconds() < gEngDelay) IOSleep(1000);
		engMark("alloc-go", 0);
	}
	uint64_t r = rceEngAllocOrig(hw);
	engMark("alloc-out", r & 0xff);
	return r;
}
extern "C" uint64_t rceEngInit(void *hw)
{
	engMark("init-in", 0);
	uint64_t r = rceEngInitOrig(hw);
	engMark("init-out", r & 0xffffffff);
	return r;
}
extern "C" uint64_t rceEngPwr(void *hw)
{
	engMark("pwr-in", 0);
	// v53: desde la 2a llamada (despertar) reponer SDMA y AGP ANTES del original. Sin NVRAM/allocs.
	// v58: tras sdmaRepower y antes del original, DisableGfxOff (espera estado==2, <=500 ms).
	uint32_t call = __sync_add_and_fetch(&gWakeCalls, 1);
	volatile uint32_t *wr = gBar5;
	if (call >= 2 && !gNoWakeFix && wr && gBar5Len > 0x1A830) {
		static const uint32_t regs[8] = { 0x1285, 0x128a, 0x1A82e, 0x1A82f, 0x2982, 0x2983, 0x1121, 0x1120 };
		gWakeEpoch = 1;
		bool gcOk = gcReadable(wr);
		for (unsigned i = 0; i < 8; i++) gWakePre[i] = (isGcAddr(regs[i]) && !gcOk) ? 0xbadf0ff0u : wr[regs[i]];
		uint32_t resp = 0;
		sdmaRepower(&resp);
		if (!gNoPmWake && gBar5Len > PM_GFXOFF_REG + 1) {
			uint32_t pr = 0, p0 = 0, pms = 0;
			uint32_t p1 = pmDisableGfxOff(wr, &pr, &p0, &pms);
			gPmHookResp = pr; gPmHookSt0 = p0; gPmHookSt1 = p1; gPmHookMs = pms; gPmHookDone = 1;
		}
		unsigned rew = 0;
		if (gAgpTop) rew = agpApply(wr, gAgpTop, gAgpBot);
		gcOk = gcReadable(wr);
		for (unsigned i = 0; i < 8; i++) gWakePost[i] = (isGcAddr(regs[i]) && !gcOk) ? 0xbadf0ff0u : wr[regs[i]];
		gWakeResp = resp;
		gWakeRew = rew;
		gWakeT = (uint32_t)uptimeSeconds();
		__sync_fetch_and_add(&gWakeSeq, 1);
	}
	uint64_t r = rceEngPwrOrig(hw);
	engMark("pwr-out", r & 0xffffffff);
	return r;
}
extern "C" uint64_t rceEngStart(void *hw)
{
	engMark("start-in", 0);
	uint64_t r = rceEngStartOrig(hw);
	engMark("start-out", r & 0xffffffff);
	return r;
}

static bool patchEngineDiag(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	uint64_t x = collectionBase + kX5000Vmaddr;
	static const uint8_t sAlloc[15] = { 0x55,0x48,0x89,0xE5,0x41,0x56,0x53,0x48,0x89,0xFB,0xBF,0x40,0x03,0x00,0x00 };
	static const uint8_t sPhase[13] = { 0x55,0x48,0x89,0xE5,0x41,0x57,0x41,0x56,0x53,0x50,0x48,0x89,0xFB };
	gEngAllocCont = x + 0x6f87fULL;
	gEngInitCont  = x + 0x72f1dULL;
	gEngPwrCont   = x + 0x73065ULL;
	gEngStartCont = x + 0x73181ULL;
	if (!rcePatchJump(x + 0x6f870ULL, sAlloc, sizeof(sAlloc), (void *)(uintptr_t)&rceEngAlloc, dbg, dbgLen)) return false;
	if (!rcePatchJump(x + 0x72f10ULL, sPhase, sizeof(sPhase), (void *)(uintptr_t)&rceEngInit, dbg, dbgLen)) return false;
	if (!rcePatchJump(x + 0x73058ULL, sPhase, sizeof(sPhase), (void *)(uintptr_t)&rceEngPwr, dbg, dbgLen)) return false;
	if (!rcePatchJump(x + 0x73174ULL, sPhase, sizeof(sPhase), (void *)(uintptr_t)&rceEngStart, dbg, dbgLen)) return false;
	return true;
}

static bool patchDispFix(uint64_t collectionBase, char *dbg, size_t dbgLen);
static bool patchTxnHook(char *dbg, size_t dbgLen);
static void startDispFix(void);

// ---------------------------------------------------------------------------------------------
// v65: relectura post-carga de los sitios ya parcheados.
//
// La System KC se mapea ENTERA y de una vez cuando kernelmanagerd se la pide (~8,6-8,8 s), pero
// cada kext se carga despues: ahi xnu aplica los fixups del kext (i386_slide_individual_kext),
// fija las protecciones y wirea sus paginas (OSKext::loadExecutable -> setVMAttributes). Nosotros
// escribimos por el mapa fisico antes de esa carga, asi que conviene comprobar que nada se perdio.
// Medido en 25G342 sobre los 172 kexts de la coleccion: las cadenas de fixups estan SOLO en
// __DATA/__DATA_CONST (0 en __TEXT), y la carga reescribe la cabecera del kext (primeros
// sizeofcmds bytes de __TEXT) y no los sitios que parcheamos (todos > 0x10000). Esta funcion
// comprueba los cuatro sitios criticos en cada boot y deja el resultado en NVRAM
// renoirlab-relost; solo lee: si algo se perdio el driver ya arranco y no se reescribe nada.
static void verifyPatchesSurvived(void)
{
	// Solo se juzgan los sitios que el parche dijo haber aplicado (gPatchMask): distinguir "nunca se
	// aplico" de "se perdio al cargar" es lo que hace util el dato en el proximo boot.
	unsigned lost = 0, noap = 0, mask = gPatchMask;
	if (!gHwBase) { putNvramRaw("renoirlab-relost", "nobase"); return; }
	// (1) tabla de firmware de HWLibs: entrada 0 = {device 0x1636, type 3}
	if (!(mask & 1)) noap |= 1;
	else if (*(const volatile uint64_t *)(uintptr_t)(gHwBase + kHwLibsVmaddr + kHwLibsTableOff) != kHwLibsEntry0)
		lost |= 1;
	// (2) hook de readAtomBios del framebuffer: 12 bytes 48 B8 <stub> FF E0
	{
		const volatile uint8_t *p = (const volatile uint8_t *)(uintptr_t)
			(gHwBase + kFbCollectionVmaddr + kFbReadAtomBiosOffset);
		uint64_t tgt = 0;
		for (unsigned i = 0; i < 8; i++) tgt |= (uint64_t)p[2 + i] << (8 * i);
		bool ok = (p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0) &&
		          tgt == (uint64_t)(uintptr_t)&rceReadAtomBios;
		if (!(mask & 2)) noap |= 2; else if (!ok) lost |= 2;
	}
	// (3) config de memoria del framebuffer: salto a rcePopulateMemoryConfig (fb+0x3BF12)
	{
		const volatile uint8_t *p = (const volatile uint8_t *)(uintptr_t)
			(gHwBase + kFbCollectionVmaddr + 0x3BF12ULL);
		uint64_t tgt = 0;
		for (unsigned i = 0; i < 8; i++) tgt |= (uint64_t)p[2 + i] << (8 * i);
		bool ok = (p[0] == 0x48 && p[1] == 0xB8 && p[10] == 0xFF && p[11] == 0xE0) &&
		          tgt == (uint64_t)(uintptr_t)&rcePopulateMemoryConfig;
		if (!(mask & 4)) noap |= 4; else if (!ok) lost |= 4;
	}
	// (4) primera rama de initializeAtomDataTable: 6 NOPs (fb+0x55271)
	{
		const volatile uint8_t *p = (const volatile uint8_t *)(uintptr_t)
			(gHwBase + kFbCollectionVmaddr + 0x55271ULL);
		bool nop = true;
		for (unsigned i = 0; i < 6; i++) if (p[i] != 0x90) nop = false;
		if (!(mask & 8)) noap |= 8; else if (!nop) lost |= 8;
	}
	if (!lost && !noap) { putNvramRaw("renoirlab-relost", "none"); accMark("relost:none"); return; }
	char b[120];
	snprintf(b, sizeof(b), "lost=%s%s%s%s notapplied=%s%s%s%s",
	         (lost & 1) ? "hwlibs " : "", (lost & 2) ? "atom " : "",
	         (lost & 4) ? "memcfg " : "", (lost & 8) ? "atomtbl " : "",
	         (noap & 1) ? "hwlibs " : "", (noap & 2) ? "atom " : "",
	         (noap & 4) ? "memcfg " : "", (noap & 8) ? "atomtbl " : "");
	putNvramRaw("renoirlab-relost", b);
	accMark(lost ? "relost:FAIL" : "relost:skip");
}

// ---------------------------------------------------------------------------------------------
// v66: enganche TEMPRANO del audio.
//
// Medido en el boot v65 (2026-12-13 14:30): la cadena se enganchaba a los 34,6 s (al final de la suite),
// AppleGFXHDAEGController y AppleGFXHDADriver arrancaban bien (status-mask=1: el codec responde) pero
// NO se creaba AppleGFXHDAEngineOutputDP (dp=0) y por eso no habia salida "HDMI" en Sonido.  En la
// otro arranque medido en este equipo el motor existe.
//
// Causa, medida en el binario de Apple (re/hda/AppleGFXHDA.s): el controlador NO consulta la pantalla;
// `AppleGFXHDAController::displayIsAttached()` lee un contador interno (+0xea8) que solo se pone cuando
// el framebuffer le manda el mensaje de arranque de pantalla.  Si el driver nace despues (34,6 s), ese
// mensaje ya paso y no se crea ningun motor: cambiar de modo y apagar/encender la pantalla (probado en
// vivo, 14:36) tampoco lo provoca.  En ese otro arranque el audio esta enganchado desde el arranque.
//
// Por eso el enganche se hace lo antes posible tras conocer la base (~8,7 s), en cuanto los parches que
// el framebuffer necesita ya estan puestos, y antes de que el framebuffer arranque (~9,8 s).  No se espera
// al hijo (eso son hasta 5 s): el diagnostico de los 80 s informa como quedo la cadena.
static void hdmiAudioEnable(uint64_t collectionBase, bool waitAttach);

// ---------------------------------------------------------------------------------------------
// v64: audio HDMI. AppleGFXHDA (misma coleccion que X5000) se engancha al audio de la GPU (HDAU, 1002:1637,
// funcion 1 del mismo dispositivo PCI que la iGPU). Tres pasos, en este orden y cada uno solo si el anterior fue bien:
//   (a) tabla interna de probe (__TEXT,__const 0x5e1d8, fila 1002:ab38): se comprueba la fila ENTERA (0x2c bytes)
//       y solo se escriben 2 bytes (0x5e1da: 38 ab -> 37 16);
//   (b) propiedad `device-id` de HDAU = 38 ab 00 00 (las fabricas de codec deciden por esa propiedad);
//   (c) se AGREGA (no se reemplaza ninguna de Apple) una personalidad copia de la AMD con IOPCIMatch
//       "0x16371002 0xAB381002" y se lanza el matching. Si (c) falla se restaura el `device-id` original.
// Corre en hwLibsPatchThread al final (tras los parches de X5000 y las dos escrituras NVRAM del SMU), nunca
// antes ni dentro de la ruta de arranque. Escape: -rceNoHdmiAudio. Diagnostico: una vez, 80-100 s, solo lectura.
// ---------------------------------------------------------------------------------------------
static bool gNoHdmiAudio;                       // -rceNoHdmiAudio
static bool gNoDispReg;                         // -rceNoDispReg (el mark dispfix: de hwLibsPatchThread va antes de gNoDispFix)
static const uint64_t kHdaVmaddr = 0x13cae000ULL;
static const uint64_t kHdaRowOff = 0x5e1d8ULL;
static const uint8_t kHdaRowStock[0x2c] = { 0x02,0x10,0x38,0xab,0x01,0x00,0x00,0x00,0x01,0x01,0x00,0x00,0x01,0x00,0x01,0x00,0x28,0x00,0x28,0x00,0x28,0x00,0x28,0x00,0x00,0x00,0x00,0x00,0x09,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x30,0x00,0x00,0x00,0x30,0x00,0x00 };
static const char kHdaPersonaXML[] = R"RCEXML(<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>com.apple.driver.AppleGFXHDA</string>
	<key>DPAlwaysDisplayRouting</key>
	<array>
		<integer>3</integer>
		<integer>33</integer>
		<integer>35</integer>
		<integer>88</integer>
	</array>
	<key>DPAudioDeviceExclusion</key>
	<array>
		<dict>
			<key>ManufacturerID</key>
			<integer>1552</integer>
			<key>ProductID</key>
			<integer>10130</integer>
		</dict>
	</array>
	<key>HighFIFOLimitSupport</key>
	<array/>
	<key>IOClass</key>
	<string>AppleGFXHDAEGController</string>
	<key>IOPCIMatch</key>
	<string>0x16371002 0xAB381002</string>
	<key>IOPCITunnelCompatible</key>
	<true/>
	<key>IOPCIUseDeviceMapper</key>
	<true/>
	<key>IOProviderClass</key>
	<string>IOPCIDevice</string>
	<key>RequireMaxBusStall</key>
	<array>
		<dict>
			<key>Layouts</key>
			<array/>
			<key>MaxBusStall</key>
			<integer>15000</integer>
		</dict>
	</array>
</dict>
</plist>)RCEXML";
static char gAudInfo[160];
static void audNote(const char *kv)
{
	size_t n = strlen(gAudInfo);
	snprintf(gAudInfo + n, sizeof(gAudInfo) - n, "%s%s", n ? " " : "", kv);
}
static unsigned countServices(const char *cls);
static void wakeReg(const char *key, const char *val);
static void wakeNv(const char *key, char *b, size_t cap);

// Estricto: IOPCIDevice con vendor 1002 / device 1637 LEIDOS DEL CONFIG SPACE, en el mismo bus (y dispositivo) que
// la iGPU 1636 (tambien leida del config space). Devuelve el nodo retenido, o nullptr.
static IOPCIDevice *hdmiFindHdau(void)
{
	IOPCIDevice *gp = OSDynamicCast(IOPCIDevice, findIgpu());
	if (!gp) return nullptr;
	if (gp->configRead16(kIOPCIConfigVendorID) != 0x1002 || gp->configRead16(kIOPCIConfigDeviceID) != 0x1636) return nullptr;
	uint8_t bus = gp->getBusNumber(), dv = gp->getDeviceNumber();
	IOPCIDevice *hit = nullptr;
	OSDictionary *m = IOService::serviceMatching("IOPCIDevice");
	if (!m) return nullptr;
	OSIterator *it = IOService::getMatchingServices(m);
	m->release();
	while (it) {
		IOPCIDevice *d = OSDynamicCast(IOPCIDevice, it->getNextObject());
		if (!d) break;
		if (d == gp) continue;
		if (d->configRead16(kIOPCIConfigVendorID) == 0x1002 && d->configRead16(kIOPCIConfigDeviceID) == 0x1637 &&
		    d->getBusNumber() == bus && d->getDeviceNumber() == dv) { hit = d; hit->retain(); break; }
	}
	if (it) it->release();
	return hit;
}

// Nombre de la clase del primer hijo (driver enganchado) en el plano de servicio, o nullptr.
static bool hdmiHdauChild(IOPCIDevice *h, char *cls, size_t n)
{
	bool has = false;
	OSIterator *ci = h->getChildIterator(gIOServicePlane);
	if (ci) {
		IOService *c = OSDynamicCast(IOService, ci->getNextObject());
		if (c) { has = true; if (cls) snprintf(cls, n, "%s", c->getMetaClass()->getClassName()); }
		ci->release();
	}
	return has;
}

static void hdmiAudioEnable(uint64_t collectionBase, bool waitAttach)
{
	IOPCIDevice *h = nullptr;
	for (int i = 0; i < 40 && !(h = hdmiFindHdau()); i++) IOSleep(500);   // espera acotada: 20 s
	if (!h) { audNote("hdau=none"); return; }
	char cls[48] = "";
	if (hdmiHdauChild(h, cls, sizeof(cls))) {            // ya tiene driver: no se toca nada
		char t[80]; snprintf(t, sizeof(t), "hdau=busy:%s", cls); audNote(t);
		h->release();
		return;
	}
	// device-id original: debe ser 37 16 (si no, algo no cuadra y no se hace nada)
	OSData *orig = OSDynamicCast(OSData, h->getProperty("device-id"));
	if (!orig || orig->getLength() < 2 || ((const uint8_t *)orig->getBytesNoCopy())[0] != 0x37 ||
	    ((const uint8_t *)orig->getBytesNoCopy())[1] != 0x16) {
		audNote("hdau=baddid");
		h->release();
		return;
	}
	orig->retain();
	audNote("hdau=ok");

	// (a) tabla de probe
	bool tblOk = false;
	{
		uint64_t base = collectionBase + kHdaVmaddr;
		const volatile uint8_t *row = (const volatile uint8_t *)(uintptr_t)(base + kHdaRowOff);
		if (base < 0xFFFFFF7E00000000ULL || base >= 0xFFFFFF8100000000ULL ||
		    *(const volatile uint32_t *)(uintptr_t)base != 0xFEEDFACF) {
			audNote("tbl=nobase");
		} else {
			bool same = true;
			for (unsigned i = 0; i < sizeof(kHdaRowStock); i++) if (row[i] != kHdaRowStock[i]) same = false;
			if (!same) {
				audNote("tbl=rowdiff");
			} else {
				static const uint8_t stk[2] = { 0x38, 0xAB }, rep[2] = { 0x37, 0x16 };
				char d[96];
				tblOk = rcePatchBytes(base + kHdaRowOff + 2, stk, rep, 2, d, sizeof(d));
				audNote(tblOk ? "tbl=ok" : "tbl=patchfail");
			}
		}
	}
	// (b) device-id de HDAU = 38 ab 00 00
	bool didOk = false;
	if (tblOk) {
		static const uint8_t nd[4] = { 0x38, 0xAB, 0x00, 0x00 };
		OSData *v = OSData::withBytes(nd, sizeof(nd));
		if (v) { h->setProperty("device-id", v); v->release(); }
		OSData *now = OSDynamicCast(OSData, h->getProperty("device-id"));
		didOk = now && now->getLength() == 4 && !memcmp(now->getBytesNoCopy(), nd, 4);
		audNote(didOk ? "did=ok" : "did=fail");
		if (!didOk) h->setProperty("device-id", orig);     // restaurar si quedo a medias
	}
	// (c) personalidad nueva + matching
	if (didOk) {
		bool perOk = false;
		OSObject *o = gIOCatalogue ? OSUnserializeXML(kHdaPersonaXML, nullptr) : nullptr;
		OSDictionary *pers = OSDynamicCast(OSDictionary, o);
		OSArray *add = pers ? OSArray::withCapacity(1) : nullptr;
		if (add) {
			add->setObject(pers);
			perOk = gIOCatalogue->addDrivers(add, true);
			add->release();
		}
		if (o) o->release();
		audNote(perOk ? "per=ok" : "per=fail");
		if (!perOk) h->setProperty("device-id", orig);     // restaurar el original
		else if (waitAttach) {
			bool att = false;
			for (int i = 0; i < 10 && !att; i++) { IOSleep(500); att = hdmiHdauChild(h, nullptr, 0); }
			audNote(att ? "att=1" : "att=0");
		}
		// v67: en el enganche temprano NO se anota att: el EGController arranca ~100 ms despues y el
		// chequeo daba 0 siempre (falso negativo).  Lo informa el diagnostico de los 80 s.
	}
	orig->release();
	h->release();
}

// Diagnostico unico (80-100 s): estado de pasos, instancias de las tres clases y 5 registros BAR5 leidos SIN escribir.
static void hdmiAudioDiag(void)
{
	unsigned eg = countServices("AppleGFXHDAEGController");
	unsigned dr = countServices("AppleGFXHDADriver");
	unsigned dp = countServices("AppleGFXHDAEngineOutputDP");
	// v67: el att real (HDAU con driver) se informa aca, con la cadena ya armada, no en el enganche.
	{
		IOPCIDevice *hh = hdmiFindHdau();
		bool att = hh && hdmiHdauChild(hh, nullptr, 0);
		if (hh) hh->release();
		audNote(att ? "att=1" : "att=0");
	}
	static const uint32_t regs[5] = { 0x5D40, 0x16b, 0x16c, 0x16d, 0x56A6 };
	char rv[5][12];
	volatile uint32_t *r = gBar5;
	if (r && gSleeping) repSite(RP_S_HDMI);
	bool rd = r && !gSleeping;
	for (unsigned i = 0; i < 5; i++) {
		if (rd && gBar5Len > regs[i] && !gSleeping) snprintf(rv[i], sizeof(rv[i]), "%x", (unsigned)r[regs[i]]);
		else snprintf(rv[i], sizeof(rv[i]), "na");
	}
	char b[320];
	snprintf(b, sizeof(b), "t=%u %s eg=%u drv=%u dp=%u r5d40=%s r16b=%s r16c=%s r16d=%s r56a6=%s",
	         (unsigned)uptimeSeconds(), gAudInfo[0] ? gAudInfo : "none", eg, dr, dp, rv[0], rv[1], rv[2], rv[3], rv[4]);
	wakeReg("RenoirAudio", b);
	char nv[120];
	snprintf(nv, sizeof(nv), "t=%u %s e%u d%u o%u", (unsigned)uptimeSeconds(), gAudInfo[0] ? gAudInfo : "none", eg, dr, dp);
	wakeNv("renoirlab-aud", nv, sizeof(nv));
}

static void hdmiAudioRun(uint64_t collectionBase)
{
	// v66: el enganche normal es el temprano (tras los parches del framebuffer).  Aqui solo se reintenta
	// si aquel no llego a crear la cadena (sin HDAU todavia, o un fallo puntual); si ya esta, no se toca.
	if (gNoHdmiAudio) audNote("off");
	else if (countServices("AppleGFXHDAEGController") == 0) hdmiAudioEnable(collectionBase, true);
	while (uptimeSeconds() < 80) IOSleep(500);
	hdmiAudioDiag();
}

// Ficha 0034: swizzle 0 (ON por defecto desde la 0038 B; -rceNoSwz0 lo apaga). En AMDRadeonX5000_AMDAccelResource::initIOSurfacePlane
// (X5000+0x1fa2c) la rama arg5!=0 carga `movabsq $0x10000000a,%rax` en +0x1fbff (10 B
// 48 B8 0A 00 00 00 01 00 00 00); el byte +0x1fc01 es el swizzle pedido (0xA). Se cambia solo
// ese byte a 0x00 (LINEAR). Todo o nada: se verifican los 10 B stock en lectura, se escribe
// con rcePatchBytes y se relee; si la relectura no es el reemplazo se restaura y se relee.
// El resultado se publica en renoirlab-swz (swz0Publish), sin depender de renoirlab-acc.
static const uint64_t kSwz0Off = 0x1fbffULL;
static bool gSwz0On;                    // -rceNoSwz0 lo apaga (ficha 0034; ON por defecto)
static volatile int gSwz0State;         // 0 no instalado, 1 ok, 2 stock, 3 pmap, 4 verify, 5 restore
static char gSwz0Dbg[64];
static void swz0Install(uint64_t x5Base)
{
	static const uint8_t stock[10] = { 0x48, 0xB8, 0x0A, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00 };
	static const uint8_t repl[10]  = { 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00 };
	uint64_t t = x5Base + kSwz0Off;
	const volatile uint8_t *p = (const volatile uint8_t *)(uintptr_t)t;
	gSwz0Dbg[0] = 0;
	for (unsigned i = 0; i < 10; i++) {
		if (p[i] != stock[i]) {
			gSwz0State = 2;
			snprintf(gSwz0Dbg, sizeof(gSwz0Dbg), "i=%u b=%02x", i, (unsigned)p[i]);
			return;
		}
	}
	if (!pmap_find_phys(kernel_pmap, t)) { gSwz0State = 3; return; }
	char d[64];
	if (rcePatchBytes(t, stock, repl, 10, d, sizeof(d))) {
		bool same = true;
		for (unsigned i = 0; i < 10; i++) if (p[i] != repl[i]) same = false;
		if (same) { gSwz0State = 1; return; }
	}
	// Verificacion fallida: restaurar el stock a partir de lo que haya y releer.
	uint8_t cur[10];
	for (unsigned i = 0; i < 10; i++) cur[i] = p[i];
	bool isStock = true;
	for (unsigned i = 0; i < 10; i++) if (cur[i] != stock[i]) isStock = false;
	if (!isStock) {
		char d2[64];
		rcePatchBytes(t, cur, stock, 10, d2, sizeof(d2));
		isStock = true;
		for (unsigned i = 0; i < 10; i++) if (p[i] != stock[i]) isStock = false;
	}
	gSwz0State = isStock ? 4 : 5;
	snprintf(gSwz0Dbg, sizeof(gSwz0Dbg), "%s", d);
}
static const char *swz0Text(void)
{
	switch (gSwz0State) {
	case 1: return "ok 0";
	case 2: return "FAIL stock";
	case 3: return "FAIL pmap";
	case 4: return "FAIL verify";
	case 5: return "FAIL restore";
	default: return "noinst";
	}
}

static void hwLibsPatchThread(void *, wait_result_t)
{
	uint64_t collectionBase = 0;
	const char *which = nullptr;
	char dbg[192];
	int iters = 0;
	for (iters = 0; iters < 4000 && !collectionBase; iters++) {
		if (!scanSummariesForCollection(&collectionBase, &which, dbg, sizeof(dbg)))
			IOSleep(5);
	}
	if (!collectionBase) {
		gPatchThreadExit = true;
		snprintf(gPatchInfo, sizeof(gPatchInfo), "patch=nobase iters=%d %s", iters, dbg);
		return;
	}
	// v65: la base se publica ANTES de la suite (no al final) para que la compuerta de probe() pueda
	// esperar a que termine; si se publicara despues, no serviria de nada.
	const int baseIters = iters;
	gCollBase = collectionBase;
	snprintf(gBaseSrc, sizeof(gBaseSrc), "%s", which ? which : "?");
	{
		char bm[128];
		snprintf(bm, sizeof(bm), "base:%s it=%d", gBaseSrc, baseIters);
		accMark(bm);
	}
	// v18 (pantalla verde): la tabla de firmware de HWLibs TIENE que estar reescrita antes de que
	// AMDRadeonX5000HWLibs haga el lookup del device 0x1636. Ese kext vive en la System KC
	// (SystemKernelExtensions.kc; su __PRELINK_INFO lleva _BootKCID y no _PageableKCID, o sea
	// KCKindPageable), que se mapea entera a los ~8,6-8,8 s, pero su summary aparece recien cuando
	// se carga (~9.5-10 s) y el probe del stack AMD arranca en la misma ventana: si antes hacemos los
	// ~40 parches de abajo (medido: ~2 s de suite; los primeros, los del framebuffer, ~0,3-0,5 s),
	// 1 de cada ~6 boots pierde la carrera y sale "Unable to find matching
	// firmware device type for device ID: 0x1636" => MetalPluginName vacio => PANTALLA VERDE.
	// Por eso este parche va PRIMERO, sin NVRAM/sync de por medio.
	char hwInfo[96];
	{
		uint64_t base = collectionBase + kHwLibsVmaddr;
		if (base < 0xFFFFFF7E00000000ULL || base >= 0xFFFFFF8100000000ULL ||
		    *(const volatile uint32_t *)(uintptr_t)base != 0xFEEDFACF) {
			snprintf(hwInfo, sizeof(hwInfo), "hwlibs=badsig(0x%llx)", (unsigned long long)base);
		} else {
			uint64_t va = base + kHwLibsTableOff;
			uint64_t before = *(const volatile uint64_t *)(uintptr_t)va;
			unsigned ppn = pmap_find_phys(kernel_pmap, va);
			if (!ppn) {
				snprintf(hwInfo, sizeof(hwInfo), "hwlibs=nopfn before=0x%llx",
				         (unsigned long long)before);
			} else {
				uint64_t paddr = ((uint64_t)ppn << 12) | (va & 0xFFFULL);
				ml_phys_write_double(paddr, kHwLibsEntry0);
				uint64_t after = *(const volatile uint64_t *)(uintptr_t)va;
				snprintf(hwInfo, sizeof(hwInfo), "hwlibs=%s it=%d before=0x%llx after=0x%llx",
				         (after == kHwLibsEntry0) ? "ok" : "verify-failed", iters,
				         (unsigned long long)before, (unsigned long long)after);
			}
		}
		char hm[150];
		snprintf(hm, sizeof(hm), "hwlibs-early:%s", hwInfo);
		accMark(hm);
	}
	putNvram("renoirlab-patch", "base-found");
	// v65 (carrera): este sync quedaba entre el parche de HWLibs y los del framebuffer.  Con -rceQuiet
	// (default) putNvram no escribe nada, asi que el sync solo gastaba tiempo en el tramo critico; se
	// conserva unicamente cuando hay algo que publicar.  Medido: el fallo se decide en ~1 ms.
	if (!gQuiet) syncNvram();

	// 1) Framebuffer: make the BIOS parser read the VBIOS from ACPI VFCT.
	char fbDbg[128], mcDbg[128], atomDbg[128];
	bool fbOk = patchFramebufferReadAtomBios(collectionBase, fbDbg, sizeof(fbDbg));
	bool mcOk = patchFramebufferMemoryConfig(collectionBase, mcDbg, sizeof(mcDbg));
	bool atomOk = patchAtomDataTable(collectionBase, atomDbg, sizeof(atomDbg));
	// v65: que sitios quedaron aplicados (lo usa la relectura post-carga). Convenio, el mismo que
	// lee verifyPatchesSurvived: bit1 tabla HWLibs, bit2 readAtomBios, bit4 memcfg, bit8 tabla ATOM.
	gPatchMask = (fbOk ? 2u : 0u) | (mcOk ? 4u : 0u) | (atomOk ? 8u : 0u);
	char ppDbg[96];
	bool ppOk = patchPowerPlayPowerUp(collectionBase, ppDbg, sizeof(ppDbg));
	char pgDbg[96];
	bool pgOk = patchFramebufferPowerUpGuard(collectionBase, pgDbg, sizeof(pgDbg));
	if (gH6On) {   // ficha 0031: sonda H6 pasiva, antes de que el framebuffer valide
		bool h6Ok = h6Install(collectionBase);
		char m[64]; snprintf(m, sizeof(m), "h6:%s%u%s", h6Ok ? "ok" : "FAIL patch", h6Ok ? 0u : (unsigned)gH6Why,
		                     gH6RestoreFail ? " restore=FAIL" : "");
		accMark(m);
	}
	{
		char dbDbg[128];
		bool dbOk = tareaSalidas(collectionBase, dbDbg, sizeof(dbDbg));
		char m[160]; snprintf(m, sizeof(m), "salidas:%s%s", dbOk ? "ok " : "FAIL ", dbDbg);
		accMark(m);
	}
	// v66: con los parches que el start del framebuffer necesita ya puestos (~8,75 s), se engancha el
	// audio ANTES de que el framebuffer arranque (~9,8 s): es el unico momento en que AppleGFXHDA
	// recibe el mensaje de pantalla y crea AppleGFXHDAEngineOutputDP.  No se espera al hijo y no se
	// toca nada si -rceNoHdmiAudio.
	if (!gNoHdmiAudio) {
		hdmiAudioEnable(collectionBase, false);
		accMark("aud-early");
	}
	{
		char dcDbg[128];
		gX5Base = collectionBase + kX5000Vmaddr;
		gX5kImg = (void *)(uintptr_t)gX5Base;
		bool dcOk = tareaMotorPantalla(collectionBase, dcDbg, sizeof(dcDbg));
		char m[160]; snprintf(m, sizeof(m), "pantalla:%s%s", dcOk ? "ok " : "FAIL ", dcDbg);
		accMark(m);
	}
	if (gSwz0On) {   // ficha 0034: swizzle 0 en initIOSurfacePlane (mismo momento que los parches TEXT de X5000)
		swz0Install(gX5Base);
		char m[96]; snprintf(m, sizeof(m), "swz:%s", swz0Text());
		accMark(m);
	}
	{
		char p2Dbg[128];
		p2Dbg[0] = 0;
		// Ficha 0027: con Flip Option 1 (ON por defecto) aqui solo se instala el hook P2; la cadena
		// (i)-(iv) de la 0026 corre en la primera llamada de rceP2 (X5000/X6000FB ya cargados).
		{
			bool p2Ok = patchP2Hook(collectionBase, p2Dbg, sizeof(p2Dbg));
			if (!gPantOn && !gFlipOpt1) {
				// P2 apagado con -rceNoFlipOpt1 y sin -rcePantalla
			} else if (p2Ok) {
				accMark("p2hook:ok");
			} else {
				snprintf(gP2FailMsg, sizeof(gP2FailMsg), "%s", p2Dbg);
				char m[220]; snprintf(m, sizeof(m), "pantalla:FAIL p2 %s", p2Dbg);
				accMark(m);
			}
		}
	}
	{
		char ihDbg[160];
		bool ihOk = patchIhHooks(collectionBase, ihDbg, sizeof(ihDbg));
		char m[200]; snprintf(m, sizeof(m), "ihhook:%s%s", ihOk ? "ok " : "FAIL ", ihDbg);
		accMark(m);
	}
	accMark(gNoIhFix ? "ihfix:off" : "ihfix:on");
	{
		char t5Dbg[128];
		t5Dbg[0] = 0;
		bool t5Ok = patchT5Hook(collectionBase, t5Dbg, sizeof(t5Dbg));
		if (t5Ok) {
			accMark("t5hook:ok");
		} else {
			char m[200];
			snprintf(m, sizeof(m), "t5hook:FAIL %s", t5Dbg);
			accMark(m);
		}
	}
	{
		char irDbg[128];
		bool irOk = patchIrqHooks(collectionBase, irDbg, sizeof(irDbg));
		char m[180]; snprintf(m, sizeof(m), "irqhook:%s%s", irOk ? "ok " : "see ", irDbg);
		accMark(m);
	}
	{
		char tsDbg[160];
		bool tsOk = patchTsHooks(collectionBase, tsDbg, sizeof(tsDbg));
		char m[200]; snprintf(m, sizeof(m), "tshook:%s%s", tsOk ? "ok " : "see ", tsDbg);
		accMark(m);
	}
	{
		char dfDbg[96];
		bool dfOk = patchDispFix(collectionBase, dfDbg, sizeof(dfDbg));
		char m[120]; snprintf(m, sizeof(m), "dispfix:%s%s%s", dfOk ? "ok " : "FAIL ", dfDbg, gNoDispReg ? " noreg" : "");
		accMark(m);
		startDispFix();
	}
	char asicDbg[96];
	bool asicOk = patchAsicInfoRenoir(collectionBase, asicDbg, sizeof(asicDbg));
	char accpDbg[96];
	bool accpOk = patchAccelPhaseProbe(collectionBase, accpDbg, sizeof(accpDbg));
	{
		char glDbg[96];
		bool glOk = patchGlProbe(collectionBase, glDbg, sizeof(glDbg));
		char m[150]; snprintf(m, sizeof(m), "glprobe:%s%s",
		                       gGlProbe ? (glOk ? "ok " : "FAIL ") : "off ", glDbg);
		accMark(m);
	}
	{
		char gbDbg[96];
		bool gbOk = patchGlBudget(collectionBase, gbDbg, sizeof(gbDbg));
		char m[170]; snprintf(m, sizeof(m), "glbudget:%s%s", gNoGlBudget ? "off" : (gbOk ? "ok " : "FAIL "), gNoGlBudget ? "" : gbDbg);
		accMark(m);
		snprintf(m, sizeof(m), "rbplus:%s", gNoRbPlus ? "off" : (gbOk ? "ok" : "FAIL"));
		accMark(m);
		accMark(gNoWakeFix ? "wakefix:off" : "wakefix:on");
	}
	{
		char epDbg[96];
		bool epOk = patchAccelEarlyProbe(collectionBase, epDbg, sizeof(epDbg));
		char m[160]; snprintf(m, sizeof(m), "accelprobe:%s%s", epOk ? "ok " : "FAIL ", epDbg);
		accMark(m);
	}
	char x5bDbg[128];
	bool x5bOk = tareaAcelerador(collectionBase, x5bDbg, sizeof(x5bDbg));
	{
		char m[180]; snprintf(m, sizeof(m), "acelerador:%s%s", x5bOk ? "ok " : "FAIL ", x5bDbg);
		accMark(m);
	}
	char x6bDbg[128];
	bool x6bOk = tareaFramebuffer(collectionBase, x6bDbg, sizeof(x6bDbg));
	{
		char m[180]; snprintf(m, sizeof(m), "framebuffer:%s%s", x6bOk ? "ok " : "FAIL ", x6bDbg);
		accMark(m);
	}
	startAccFlusher();
	char smuDbg[96];
	bool smuOk = patchSmuUnsupported(collectionBase, smuDbg, sizeof(smuDbg));
	char pspDbg[96];
	bool pspOk = patchPspVersion(collectionBase, pspDbg, sizeof(pspDbg));
	gHwBase = collectionBase;
	char pswDbg[96];
	bool pswOk = patchPspSwInit(collectionBase, pswDbg, sizeof(pswDbg));
	{
		char sfDbg[96];
		bool sfOk = patchSdmaFamily(collectionBase, sfDbg, sizeof(sfDbg));
		char m[120]; snprintf(m, sizeof(m), "sdmafam:%s", sfOk ? "ok" : sfDbg);
		accMark(m);
	}
	{
		char pqDbg[96];
		bool pqOk = patchNoSdmaPageQueue(collectionBase, pqDbg, sizeof(pqDbg));
		char m[120]; snprintf(m, sizeof(m), "nopageq:%s", pqOk ? "ok" : pqDbg);
		accMark(m);
	}
	{
		char vpDbg[96];
		bool vpOk = patchVmpPoll(collectionBase, vpDbg, sizeof(vpDbg));
		char m[120]; snprintf(m, sizeof(m), "vmp:%s%s", vpOk ? "ok " : "FAIL ", vpDbg);
		accMark(m);
	}
	{
		char goDbg[96];
		bool goOk = patchNoGfxOff(collectionBase, goDbg, sizeof(goDbg));
		char m[120]; snprintf(m, sizeof(m), "nogfxoff:%s%s", goOk ? "ok " : "FAIL ", goDbg);
		accMark(m);
	}
	{
		char srDbg[96];
		bool srOk = patchSdmaResetFix(collectionBase, srDbg, sizeof(srDbg));
		char m[120]; snprintf(m, sizeof(m), "sdmarst:%s%s", srOk ? "ok " : "FAIL ", srDbg);
		accMark(m);
	}
	if (gProbe49) patch49Install(collectionBase);   // ficha 0049
	{
		char vfDbg[96];
		bool vfOk = patchVramFix(collectionBase, vfDbg, sizeof(vfDbg));
		char m[120]; snprintf(m, sizeof(m), "vramfix:%s%s", vfOk ? "ok " : "FAIL ", vfDbg);
		accMark(m);
	}
	{
		char mpDbg[128];
		bool mpOk = patchMapProcFix(collectionBase, mpDbg, sizeof(mpDbg));
		if (gNoVramFix || gNoMapProcFix) {
			accMark("mpfix:off");
		} else if (mpOk) {
			accMark("mpfix:ok");
		} else {
			char m[180];
			snprintf(m, sizeof(m), "mpfix:FAIL %s", mpDbg);
			accMark(m);
		}
	}
	{
		char crDbg[128];
		crDbg[0] = 0;
		bool crOk = patchCtxRepair(collectionBase, crDbg, sizeof(crDbg));
		if (gNoVramFix || gNoCtxRepair) {
			accMark("ctxfix:off");
		} else if (gCtxProbe) {
			accMark("ctxfix:off ctxprobe");
		} else if (crOk) {
			accMark("ctxfix:ok");
		} else {
			char m[200];
			snprintf(m, sizeof(m), "ctxfix:FAIL %s", crDbg);
			accMark(m);
		}
	}
	{
		char giDbg[96];
		bool giOk = patchGcInvWait(collectionBase, giDbg, sizeof(giDbg));
		char m[160]; snprintf(m, sizeof(m), "gcinv:%s%s gfxinv:%s", giOk ? "ok " : "FAIL ", giDbg,
		                      gNoGfxInv ? "off" : "on");
		accMark(m);
	}
	{
		char cpDbg[128];
		cpDbg[0] = 0;
		(void)patchCtxProbe(collectionBase, cpDbg, sizeof(cpDbg));
	}
	{
		char hlDbg[96];
		bool hlOk = patchNoHangLog(collectionBase, hlDbg, sizeof(hlDbg));
		char m[120]; snprintf(m, sizeof(m), "nohanglog:%s", hlOk ? "ok" : hlDbg);
		accMark(m);
	}
	{
		char mcDbg[96];
		bool mcOk = patchMecProbe(collectionBase, mcDbg, sizeof(mcDbg));
		char m[120]; snprintf(m, sizeof(m), "mecprobe:%s", mcOk ? "ok" : mcDbg);
		accMark(m);
	}
	{
		char osDbg[96];
		bool osOk = patchStartOneSdma(collectionBase, osDbg, sizeof(osDbg));
		char m[120]; snprintf(m, sizeof(m), "onesdma:%s", osOk ? "ok" : osDbg);
		accMark(m);
	}
	{
		char vtDbg[96];
		bool vtOk = patchEndVmptTrap(collectionBase, vtDbg, sizeof(vtDbg));
		char m[120]; snprintf(m, sizeof(m), "vmpttrap:%s", vtOk ? "ok" : vtDbg);
		accMark(m);
	}
	{
		char dcDbg[96];
		bool dcOk = patchDcAsicCaps(collectionBase, dcDbg, sizeof(dcDbg));
		char m[120]; snprintf(m, sizeof(m), "dccaps:%s", dcOk ? "ok" : dcDbg);
		accMark(m);
	}
	{
		char uvDbg[96];
		bool uvOk = patchNoUvdCap(collectionBase, uvDbg, sizeof(uvDbg));
		char m[120]; snprintf(m, sizeof(m), "nouvd:%s", uvOk ? "ok" : uvDbg);
		accMark(m);
	}
	if (gMmSkip) {
		char mmDbg[96];
		accMark(patchMmQueuesSkip(collectionBase, mmDbg, sizeof(mmDbg)) ? "mmskip-ok" : "mmskip-fail");
	}
	if (!pswOk) { pspOk = false; snprintf(pspDbg, sizeof(pspDbg), "swinit:%s", pswDbg); }
	accMark("stage:gcver");
	char gcDbg[96];
	bool gcOk = patchGcVersion(collectionBase, gcDbg, sizeof(gcDbg));
	if (!gcOk) { pspOk = false; snprintf(pspDbg, sizeof(pspDbg), "gc:%s", gcDbg); }
	accMark("stage:getfw");
	char fwDbg[96];
	bool fwOk = patchGetIpFw(collectionBase, fwDbg, sizeof(fwDbg));
	if (!fwOk) { pspOk = false; snprintf(pspDbg, sizeof(pspDbg), "fw:%s", fwDbg); }
	accMark("stage:npfw");
	char npDbg[96];
	bool npOk = patchPspNpFwLoad(collectionBase, npDbg, sizeof(npDbg));
	if (!npOk) { pspOk = false; snprintf(pspDbg, sizeof(pspDbg), "np:%s", npDbg); }
	accMark("stage:npall");
	char npaDbg[96];
	bool npaOk = patchPspNpFwLoadAll(collectionBase, npaDbg, sizeof(npaDbg));
	if (!npaOk) { pspOk = false; snprintf(pspDbg, sizeof(pspDbg), "npa:%s", npaDbg); }
	accMark("stage:engines");
	char engDbg[96];
	bool engOk = patchAcceleratorEngines(collectionBase, engDbg, sizeof(engDbg));
	if (!engOk) { pspOk = false; snprintf(pspDbg, sizeof(pspDbg), "eng:%s", engDbg); }
	if (!gNoEng) {
		char svDbg[96];
		if (!patchAccelStartSurvive(collectionBase, svDbg, sizeof(svDbg)))
			{ pspOk = false; snprintf(pspDbg, sizeof(pspDbg), "survive:%s", svDbg); }
	}
	if (engOk) {
		char edDbg[96];
		if (!patchEngineDiag(collectionBase, edDbg, sizeof(edDbg)))
			{ pspOk = false; snprintf(pspDbg, sizeof(pspDbg), "engdiag:%s", edDbg); }
	}

	accMark("stage:hwlibs");
	// 2) HWLibs: v18 ya reescribio la tabla de firmware al principio (antes de esta suite, para
	// ganarle la carrera al probe de HWLibs). Aca solo se re-verifica y se reporta.
	{
		uint64_t hb = collectionBase + kHwLibsVmaddr;
		if (hb >= 0xFFFFFF7E00000000ULL && hb < 0xFFFFFF8100000000ULL &&
		    *(const volatile uint32_t *)(uintptr_t)hb == 0xFEEDFACF) {
			uint64_t va = hb + kHwLibsTableOff;
			uint64_t now = *(const volatile uint64_t *)(uintptr_t)va;
			if (now != kHwLibsEntry0) {
				unsigned ppn = pmap_find_phys(kernel_pmap, va);
				if (ppn) {
					uint64_t paddr = ((uint64_t)ppn << 12) | (va & 0xFFFULL);
					ml_phys_write_double(paddr, kHwLibsEntry0);
				}
				char rm[140];
				snprintf(rm, sizeof(rm), "hwlibs-recheck:now=0x%llx (reparcheado)",
				         (unsigned long long)now);
				accMark(rm);
			}
		}
	}
	// v65: la tabla de HWLibs cuenta como aplicada si, tras la relectura de arriba, ya tiene nuestra
	// entrada (asi la relectura post-carga no la denuncia como "perdida" cuando nunca se pudo escribir).
	if (*(const volatile uint64_t *)(uintptr_t)(collectionBase + kHwLibsVmaddr + kHwLibsTableOff) == kHwLibsEntry0)
		gPatchMask |= 1;
	if (gProbe49) patch49InstallAcc();   // ficha 0050: E5-E7, antes de liberar el acelerador
	gAccPatchesDone = true;
	accMark("patches-done");
	// v67: la carrera en UNA sola clave (antes habia una para la base y la compuerta no se podia leer):
	// que ref dio la base, cuantas vueltas, cuanto espero la compuerta (o "none" si no entro) y cuando
	// termino la suite.  Se publica ya, no a los 35 s: si el boot muere en el bring-up, el dato sobrevive.
	{
		char bk[192];
		if (gProbeGateUsed)
			snprintf(bk, sizeof(bk), "src=%s it=%d base=0x%llx gate=%ums pdone=%us",
			         gBaseSrc, baseIters, (unsigned long long)collectionBase,
			         gProbeGateMs, (unsigned)uptimeSeconds());
		else
			snprintf(bk, sizeof(bk), "src=%s it=%d base=0x%llx gate=none pdone=%us",
			         gBaseSrc, baseIters, (unsigned long long)collectionBase,
			         (unsigned)uptimeSeconds());
		putNvramRaw("renoirlab-race", bk);
		syncNvram();
	}

	snprintf(gPatchInfo, sizeof(gPatchInfo),
	         "patch iters=%d ref=%s base=0x%llx t=%us %s memcfg=%s %s pp=%s fbg=%s asic=%s accp=%s x5b=%s x6b=%s hwlibs=%s",
	         iters, which, (unsigned long long)collectionBase, (unsigned)uptimeSeconds(),
	         fbOk ? "fb=ok" : fbDbg, mcOk ? "ok" : mcDbg,
	         atomOk ? atomDbg : atomDbg, ppOk ? "ok" : ppDbg,
	         pgOk ? "ok" : pgDbg, asicOk ? "ok" : asicDbg,
	         accpOk ? "ok" : accpDbg, x5bOk ? "ok" : x5bDbg, x6bOk ? "ok" : x6bDbg, hwInfo);
	putNvram("renoirlab-patch", gPatchInfo);
	accMark("patch-info-written");
	IOSleep(1500);
	char vb[192];
	snprintf(vb, sizeof(vb),
	         "calls=%llu tbl=0x%llx img=0x%llx vid=0x%04x did=0x%04x res=%d",
	         (unsigned long long)gVbiosCalls, (unsigned long long)gVbiosTableLen,
	         (unsigned long long)gVbiosImageLen, (unsigned)gVbiosVendor,
	         (unsigned)gVbiosDevice, (int)gVbiosResult);
	putNvram("renoirlab-vbios", vb);
	{
		// Ficha 0044: misma base que renoirlab-patch, para atribuir este texto al mismo arranque.
		size_t vl = strlen(gVbiosDump);
		snprintf(gVbiosDump + vl, sizeof(gVbiosDump) - vl, " base=0x%llx", (unsigned long long)collectionBase);
	}
	putNvram("renoirlab-vbios2", gVbiosDump);

	// SMU hook outcome: TTL init runs a few hundred ms after this thread patches, but
	// give it margin and write twice so a later hang still leaves the first sample.
	for (int pass = 0; pass < 2; pass++) {
		IOSleep(pass ? 20000 : 4000);
		char smu[160];
		snprintf(smu, sizeof(smu), "patch=%s psp=%s calls=%d ver=0x%x res=%d resets=%d pass=%d",
		         smuOk ? "ok" : smuDbg, pspOk ? "ok" : pspDbg, (int)gSmuHookCalls, (unsigned)gSmuHookVersion,
		         (int)gSmuHookResult, (int)gSmuResetCalls, pass);
		putNvram("renoirlab-smu", smu);
	}
	// v65: publicacion viva de la carrera (putNvram es no-op con -rceQuiet, que es el default) y
	// relectura post-carga. Dos claves nuevas NVRAM: renoirlab-base (que ref gano y con que base) y
	// renoirlab-relost (si algun sitio parcheado volvio a sus bytes originales). Una escritura por boot.
	verifyPatchesSurvived();
	syncNvram();
	// v64: audio HDMI, al final del hilo. No depende del resultado de los parches de X5000: hdmiAudioEnable valida
	// por su cuenta la cabecera Mach-O, la fila entera y el nodo HDAU.
	hdmiAudioRun(collectionBase);
}

static void startHwLibsPatch(void)
{
	thread_t th = nullptr;
	if (kernel_thread_start(&hwLibsPatchThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
}

// ---------------------------------------------------------------------------
// Display pipe interrupt registration (2026-12-09 12:40).
//
// Apple's X6000 framebuffer does not install VBlank/VUpdate from
// enableController: the FB's setAttribute handler does it on the "wsrv"
// request (AmdFbPresenter::enableTransactions -> setPipeInterruptState(true)),
// and the registration that must run first (registerPipeInterrupts, normally
// triggered by the AGDC "dpti" request) never happens on this APU because AGDC
// reports "Controller is NOT enabled". setPipeInterruptState then enables the
// transaction machinery with the three interrupt refs still NULL, so VUpdate
// may fire from the accelerator path but no VBlank handler exists to complete
// the display transaction. That is the WindowServer "transaction stamp time
// out" (10:27/10:51/11:47 boots): client 0x04/0x3c never appears in the IH ring.
//
// Two independent actions:
//  1) hook AmdRadeonFramebuffer::setPipeInterruptState (FB+0xADC2) so that,
//     before the original body runs with enable=true, registerPipeInterrupts
//     (FB+0xB0E4) is called when no handler is registered yet;
//  2) a thread that repeats the same try once the presenter exists (in case
//     Apple never sends the request) and publishes a diagnosis to NVRAM.
//
// Stock prologue at 0xADC2 (12 bytes):
//   55 48 89 E5 41 56 53 89 F0 48 89 FB
// continuation 0xADCE (48 8B B7 C0 89 00 00 = movq 0x89c0(%rdi),%rsi).
//
// Read-only diagnosis in the same thread (same chain registerPipeInterrupts
// uses): fb+0x8a50 -> vtbl+0x120 -> vtbl+0xd8(fbindex,0) is the display pipe
// index, and fb+0x8a48 -> vtbl+0x118(pipe,type) is the AmdInterruptEvent* for
// type 0 (VBlank), 1 (VSync), 2 (VUpdate). If those lookups return NULL while
// the later register/enable step fails, the source table is the problem; if
// they return events but refs stay NULL, the failure is in register/enable.
// Escape: -rceNoDispFix.
static bool      gNoDispFix;          // -rceNoDispFix
static uint64_t  gFbImg;              // runtime base of the X6000 framebuffer image
static volatile int      gDispPatched;
static volatile int      gDispBusy;
static volatile uint32_t gDispHits, gDispRegOk, gDispRegErr, gDispState;
static volatile uint32_t gDalCount = 0xFFFFFFFFu, gDalFbIdx = 0xFFFFFFFFu;
static volatile uint64_t gDalObj, gDalFbObj;
static volatile uint64_t gFbObjV;      // the AMDRadeonX6000_AmdRadeonFramebuffer service (for fb+0x89B8 etc.)
static volatile uint32_t gDispManual;
static volatile int64_t  gDispRegRc = -1, gDispStateRc = -1;
static volatile uint32_t gDispHookHits, gDispHookAre, gDispHookRc, gDispHookPipe = 0xFFFFFFFFu;
static volatile uint64_t gDispHookT, gDispHookRefs[3];
static volatile uint32_t gDispAgdcEn = 0xFFFFFFFFu, gDispAgdcKids;
static volatile uint32_t gDispAgdcForced;
static bool gNoAgdcForce;              // -rceNoAgdcForce
// Ficha 0026 (iii): guarda de DAL vivo antes de encender display+0x518 bit0 en
// rceP2. Exige gDalObj y gDalFbObj no nulos (los fija rceDispPipe), gDalCount
// valido con fbIndex < gDalCount y que rceDispPipe resolviera el pipe
// (gDispHookPipe != 0xFFFFFFFF). Si no, 0x518 queda 0 y se cuenta el rechazo.
static uint64_t flipOpt1FbObj(void) { return gFbObjV; }
static bool flipOpt1DalGuard(uint32_t fbIndex)
{
	uint64_t dobj = gDalObj, fbo = gDalFbObj;
	uint32_t dc = gDalCount;
	if (!dobj || !fbo) return false;
	if (dc == 0xFFFFFFFFu || fbIndex >= dc) return false;
	if (gDispHookPipe == 0xFFFFFFFFu) return false;
	return true;
}
// 2026-12-10 14:20: frametest on the USB boot measured gpu_wait = 2.24-2.46 s for a trivial
// command buffer (healthy boot: 0.37 ms) while the display link ran at 75/s and no GPU stall was
// recorded. 2.2-2.5 s matches this driver's own heartbeat period (2 s): that thread does three
// IORegistry walks (countServices), putNvram and syncNvram every 2 s, and dispFixThread does another
// serviceMatching walk every second. Those take the IORegistry lock that userclient completion paths
// also need. -rceQuiet silences every periodic registry/NVRAM/log job from the start: the hooks and
// the panic dump (which carries all the counters) stay intact, only the polling noise goes away.
static bool gNoSwVblank;               // -rceNoSwVblank
static bool gSwAck;                    // -rceSwAck: restore the old "clear every event" behaviour
static volatile uint32_t gSwBlank, gSwUpdate, gSwActive;
static volatile uint32_t gSwSeenBlank, gSwSeenUpdate;   // events observed (Apple's handler owns them)
static volatile uint32_t gSwStaleBlank, gSwStaleUpdate; // events cleared by us because they were stuck
static volatile uint64_t gDispLastReg, gDispLastState;
static volatile uint32_t gDispPipe = 0xFFFFFFFFu, gDispFbIdx = 0xFFFFFFFFu;
static volatile uint64_t gDispEv[3];
static volatile uint64_t gDispRefs[6];
static volatile uint32_t gDispGs0 = 0xFFFFFFFFu, gDispGs1 = 0xFFFFFFFFu;
static char gDisp[900];

typedef uint32_t (*RceFbU32Fn)(void *);
typedef uint32_t (*RceFbStateFn)(void *, uint32_t);

static inline uint32_t rceAreReg(void *fb) { return ((RceFbU32Fn)(uintptr_t)(gFbImg + 0xAE2AULL))(fb) & 1u; }
static inline uint32_t rceRegPipe(void *fb) { return ((RceFbU32Fn)(uintptr_t)(gFbImg + 0xB0E4ULL))(fb); }
// Defined later; used here so the OTG enables are applied *after* Apple's
// setPipeInterruptState body, not every 5 s from the watch thread.
static void dcnIrqSnapshot(volatile uint32_t *r);
static inline uint32_t rceSetPipe(void *fb, uint32_t en)
{
	uint32_t rc = ((RceFbStateFn)(uintptr_t)(gFbImg + 0xADC2ULL))(fb, en);
	if (en && gBar5) dcnIrqSnapshot(gBar5);
	return rc;
}

// Boot 12:36 (USB, dispfix) showed why Apple never installs the pipe handlers:
// the DAL has no display path for this framebuffer, so registerPipeInterrupts
// gets pipe = 0xffffffff from getDisplayPathPipeIndex (DAL+0x6bc98) and hits the
// silent `pipe > 5 -> return 0` at 0xB144. The three AmdInterruptEvent objects
// for this framebuffer do exist: initializePipeInterrupts (0xAD0C) found them by
// 4CC at fb+0x89b0 (VBlank "vblx"), fb+0x89e0 (VUpdate "vbl "), fb+0x89c8
// (VSync "vsnc"). Register Apple's own handlers on those events and store the
// returned references exactly where setPipeInterruptState expects them
// (entry+0x10), bypassing the missing DAL display path.
static unsigned rceManualRegOne(void *fb, uint32_t evOff, uint32_t handlerOff)
{
	uint8_t *p = (uint8_t *)fb;
	void *event = *(void **)(p + evOff);
	if (!event) return 0;
	if (*(void **)(p + evOff + 0x10)) return 0;          // already registered
	void **vt = *(void ***)event;
	void *reg = vt[0x148 / 8];                           // registerInternalHandler(handler, target)
	if (!reg) return 0;
	void *ref = ((void *(*)(void *, void *, void *))reg)(event,
	             (void *)(uintptr_t)(gFbImg + handlerOff), fb);
	if (!ref) return 0;
	*(void **)(p + evOff + 8) = event;                   // event slot (Apple also stores it at +8)
	*(void **)(p + evOff + 0x10) = ref;                  // ref consumed by setPipeInterruptState
	return 1;
}

static unsigned rceManualRegister(void *fb)
{
	unsigned n = 0;
	n += rceManualRegOne(fb, 0x89b0, 0xB2E4);             // VBlank  -> HandleVerticalBlankInterrupt
	n += rceManualRegOne(fb, 0x89e0, 0xB336);             // VUpdate -> HandleVerticalUpdateInterrupt
	return n;
}

// Same chain registerPipeInterrupts uses: dalHelper->getDal(), then
// dal->vtable+0xD8(fbindex, 0). Returns 0xFFFFFFFF when the DAL has no display
// path yet (early boot) or the chain fails.
static uint32_t rceDispPipe(void *fb)
{
	uint8_t *p = (uint8_t *)fb;
	void *display = *(void **)(p + 0x8a50);
	if (!display) return 0xFFFFFFFFu;
	void **v1 = *(void ***)display;
	if (!v1[0x120 / 8]) return 0xFFFFFFFFu;
	void *o = ((void *(*)(void *))v1[0x120 / 8])(display);
	if (!o) return 0xFFFFFFFFu;
	gDalObj = (uint64_t)(uintptr_t)o;
	void *arr = *(void **)((uint8_t *)o + 0x648);
	if (arr) gDalCount = *(uint32_t *)((uint8_t *)arr + 0x1c);
	if (gDalCount != 0xFFFFFFFFu && (uint32_t)p[0x1e0] < gDalCount)
		gDalFbObj = (uint64_t)(uintptr_t)*(void **)((uint8_t *)o + 0x470 + (uint64_t)(uint32_t)p[0x1e0] * 8);
	void **v2 = *(void ***)o;
	if (!v2[0xd8 / 8]) return 0xFFFFFFFFu;
	return ((uint32_t (*)(void *, uint32_t, uint32_t))v2[0xd8 / 8])(o, (uint32_t)p[0x1e0], 0);
}

// AGDC controller state: byte +0x129 is the flag set by setControllerEnabled()
// (AGDC command from displaypolicyd); child count shows whether WindowServer /
// displaypolicyd have connected their AppleGraphicsDeviceControlClient.
static void rceDispAgdc(void)
{
	OSDictionary *m = IOService::serviceMatching("AMDRadeonX6000_AmdAgdcServices");
	if (!m) return;
	OSIterator *it = IOService::getMatchingServices(m);
	m->release();
	if (!it) return;
	IOService *s = OSDynamicCast(IOService, it->getNextObject());
	if (s) {
		volatile uint8_t *flag = (volatile uint8_t *)s + 0x129;
		uint32_t en = *flag & 1u;
		// If displaypolicyd never sent setControllerEnabled, every non-whitelisted
		// AGDC command (display configuration, IRQ handoff) is skipped. Force the
		// flag once the display stack exists and record that we did it.
		if (!en && !gNoAgdcForce && uptimeSeconds() >= 15) {
			*flag = 1;
			gDispAgdcForced++;
			en = *flag & 1u;
		}
		gDispAgdcEn = en;
		unsigned n = 0;
		OSIterator *ci = s->getChildIterator(gIOServicePlane);
		while (ci && ci->getNextObject() && n < 64) n++;
		if (ci) ci->release();
		gDispAgdcKids = n;
	}
	it->release();
}

extern "C" void rceDispSetPipeHook(void *fb, uint32_t en);
extern "C" void rceDispSetPipeStub(void);
extern "C" uint64_t gSetPipeCont;
uint64_t gSetPipeCont;
__asm__(
	".text\n"
	".globl _rceDispSetPipeStub\n"
	"_rceDispSetPipeStub:\n"
	"\tpushq %rbp\n"
	"\tmovq %rsp, %rbp\n"
	"\tpushq %r14\n"
	"\tpushq %rbx\n"
	"\tmovq %rdi, %rbx\n"
	"\tmovl %esi, %r14d\n"
	"\tmovq %rbx, %rdi\n"
	"\tmovl %r14d, %esi\n"
	"\tcallq _rceDispSetPipeHook\n"
	"\tmovq %rbx, %rdi\n"
	"\tmovl %r14d, %eax\n"
	"\tjmpq *_gSetPipeCont(%rip)\n");

extern "C" void rceDispSetPipeHook(void *fb, uint32_t en)
{
	gDispHits++;
	if (!en || !fb || !gFbImg) return;
	uint8_t *p = (uint8_t *)fb;
	if (!*(void **)(p + 0x8a28) || !*(void **)(p + 0x8a48) ||
	    !*(void **)(p + 0x8a58) || !*(void **)(p + 0x8a50)) return;
	/* Called from Apple's setAttribute "wsrv" (WindowServer enables transactions) or from
	 * our own thread. Record how the DAL pipe map looks at this exact moment; the early
	 * boot probe got -1 because enableController had not created the display paths yet. */
	gDispHookHits++;
	gDispHookT = uptimeSeconds();
	gDispHookPipe = rceDispPipe(fb);
	gDispHookAre = rceAreReg(fb);
	if (!gDispHookAre && !gNoDispReg) {
		if (!__sync_lock_test_and_set(&gDispBusy, 1)) {
			uint32_t rc = rceRegPipe(fb);
			gDispHookRc = rc;
			if (rc == 0) gDispRegOk++; else { gDispRegErr++; gDispRegRc = (int64_t)rc; }
			__sync_lock_release(&gDispBusy);
		}
		gDispHookAre = rceAreReg(fb);
	}
	gDispFbIdx = p[0x1e0];
	gFbObjV = (uint64_t)(uintptr_t)fb;
	gDispHookRefs[0] = *(uint64_t *)(p + 0x89c0);   // VBlank reference
	gDispHookRefs[1] = *(uint64_t *)(p + 0x89f0);   // VUpdate reference
	gDispHookRefs[2] = *(uint64_t *)(p + 0x89d8);   // VSync reference
	// WindowServer reaches the original 0xADC2 directly, so the trampoline hook
	// must also set the OTG VSTARTUP/VUPDATE enables; the stock body runs after
	// this hook, and rceSetPipe() re-applies them after the body.
	if (gBar5) dcnIrqSnapshot(gBar5);
}

static uint32_t rceDispGs(void)
{
	IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, findIgpu());
	if (!pci) return 0xFFFFFFFFu;
	IOMemoryMap *map = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress5);
	if (!map) return 0xFFFFFFFFu;
	uint32_t v = 0xFFFFFFFFu;
	if (map->getLength() >= (0x34C0ULL + 0x1b8aULL + 1) * 4)
		v = ((volatile uint32_t *)(uintptr_t)map->getVirtualAddress())[0x34C0 + 0x1b8a];
	map->release();
	return v;
}

static void rceDispPublish(void)
{
	snprintf(gDisp, sizeof(gDisp),
	         "t=%llu hit=%u/%u areg=%u rc=%x man=%u pipe=%x idx=%x ref=%llx/%llx/%llx gs=%x/%x agdc=%d/%u/%u st=%u/%lld ev=%llx/%llx/%llx fref=%llx/%llx dal=%x/%x/%u/%x",
	         (unsigned long long)gDispHookT, gDispHits, gDispHookHits, gDispHookAre, gDispHookRc,
	         gDispManual, gDispHookPipe, gDispFbIdx,
	         (unsigned long long)gDispHookRefs[0], (unsigned long long)gDispHookRefs[1],
	         (unsigned long long)gDispHookRefs[2], gDispGs0, gDispGs1,
	         (int)gDispAgdcEn, gDispAgdcKids, gDispAgdcForced, gDispState, (long long)gDispStateRc,
	         (unsigned long long)gDispEv[0], (unsigned long long)gDispEv[1], (unsigned long long)gDispEv[2],
	         (unsigned long long)gDispRefs[0], (unsigned long long)gDispRefs[1],
	         (unsigned)(uint64_t)gDalObj, (unsigned)(uint64_t)gDalFbObj, gDalCount, (unsigned)(uint64_t)gDalObj >> 16);
	putNvram("renoirlab-disp", gDisp);
	IOLog(RCE_TAG "DISP pipe=%x areg=%u refs=%llx/%llx/%llx dal=%x/%x/%u\n",
	      gDispHookPipe, gDispHookAre,
	      (unsigned long long)gDispHookRefs[0], (unsigned long long)gDispHookRefs[1],
	      (unsigned long long)gDispHookRefs[2],
	      (unsigned)(uint64_t)gDalObj, (unsigned)(uint64_t)gDalFbObj, gDalCount);
}

// ficha 0062: sonda de sólo lectura (-rce62)
// Offsets: dcn_2_1_0_offset.h:7269,7351,7433,7515 (FMTn_FMT_BIT_DEPTH_CONTROL), 9689-11009 (DIGn_HDMI_CONTROL);
// base DCN segmento 2 = 0x34C0 dwords: renoir_ip_offset.h:1369.  No escribe nada en la GPU.
static bool gProbe62;
static void p62Thread(void *, wait_result_t)
{
	static const uint32_t regs[9] = { 0x1841, 0x189b, 0x18f5, 0x194f, 0x2071, 0x2171, 0x2271, 0x2371, 0x2471 };
	uint32_t v[9];
	IOSleep(60000);
	for (unsigned i = 0; i < 9; i++) v[i] = 0xFFFFFFFFu;
	IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, findIgpu());
	IOMemoryMap *map = pci ? pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress5) : nullptr;
	if (map) {
		for (unsigned i = 0; i < 9; i++)
			if (map->getLength() >= (0x34C0ULL + regs[i] + 1) * 4)
				v[i] = ((volatile uint32_t *)(uintptr_t)map->getVirtualAddress())[0x34C0 + regs[i]];
		map->release();
	}
	char m[160];
	snprintf(m, sizeof(m), "fmt=%08X,%08X,%08X,%08X dig=%08X,%08X,%08X,%08X,%08X",
	         v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8]);
	if (gIgpuNode) {
		OSString *s = OSString::withCString(m);
		if (s) { gIgpuNode->setProperty("renoirlab-0062", s); s->release(); }
	}
	char l[176];
	snprintf(l, sizeof(l), "p62:%s", m);
	accMark(l);
}
static void startProbe62(void)
{
	thread_t th = nullptr;
	if (kernel_thread_start(&p62Thread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
}

// v57 (despertar, pantalla): tras suspender, OTG0 GLOBAL_SYNC_STATUS queda a 0 (INT_EN b0/b12 perdidos) y
// los hilos que en boot encienden esas interrupciones (dispFix/txnAssist/swVblank) ya habian terminado
// (180 rondas / uptime 300 s). dispWin() los mantiene vivos 120 s tras cada despertar; fuera de la ventana
// solo duermen mirando gWakeSeq/gWakeT (memoria). Escape: -rceNoDispWake (o -rceNoWakeFix): terminan como antes.
static bool gNoDispWake;                       // -rceNoDispWake
static bool dispWakeWin(void) { return gWakeSeq != 0 && (uptimeSeconds() - gWakeT) < 120; }
static bool dispWin(uint64_t limit)
{
	if (uptimeSeconds() < limit) return true;
	return !gNoDispWake && !gNoWakeFix && dispWakeWin();
}
static void wakeNv(const char *key, char *b, size_t cap);
// Anillo del IH mapeado una sola vez (mapa propio como ihHistUpdate); try-lock entre hilos.
static volatile int gIhMapBusy;
static IOMemoryDescriptor *gIhMd; static IOMemoryMap *gIhMm; static uint64_t gIhMbase; static uint32_t gIhMsize;
static const volatile uint32_t *ihRingMap(volatile uint32_t *r, uint32_t *n, uint32_t *w)
{
	uint32_t cntl = r[0x1120], size = 4u << ((cntl >> 1) & 0x1f);
	uint64_t base = ((uint64_t)(r[0x1122] & 0xff) << 40) | ((uint64_t)r[0x1121] << 8);
	if (cntl == 0xffffffff || !base || base >= 0xf400000000ULL || size > 0x100000 || size < 64) return nullptr;
	if (!gIhMm || base != gIhMbase || size != gIhMsize) {
		if (gIhMm) { gIhMm->release(); gIhMd->release(); gIhMm = nullptr; gIhMd = nullptr; }
		gIhMd = IOMemoryDescriptor::withAddressRange(base, size, kIODirectionIn | kIOMemoryMapperNone, nullptr);
		gIhMm = gIhMd ? gIhMd->map() : nullptr;
		if (!gIhMm) { if (gIhMd) { gIhMd->release(); gIhMd = nullptr; } return nullptr; }
		gIhMbase = base; gIhMsize = size;
	}
	*n = size / 32;
	*w = (r[0x1124] & (size - 1) & ~31u) / 32;
	return (const volatile uint32_t *)(uintptr_t)gIhMm->getVirtualAddress();
}
// Cursor sobre el anillo: cuenta solo las IV NUEVAS desde el despertar (client 0x04 por src 3c/57/23).
static uint32_t gDwIv[4], gDwCur, gDwLost;       // 3c, 57, 23, otras de client 04
static bool gDwCurInit;
static void ihCursorReset(void) { gDwCurInit = false; gDwIv[0] = gDwIv[1] = gDwIv[2] = gDwIv[3] = 0; gDwLost = 0; }
static void ihCursor(volatile uint32_t *r)
{
	if (__sync_lock_test_and_set(&gIhMapBusy, 1)) return;
	uint32_t n = 0, w = 0;
	const volatile uint32_t *q = ihRingMap(r, &n, &w);
	if (q) {
		if (!gDwCurInit) { gDwCur = w; gDwCurInit = true; }
		else {
			uint32_t cnt = (w + n - gDwCur) % n;
			if (cnt > n / 2) { gDwLost++; gDwCur = w; cnt = 0; }
			for (uint32_t k = 0; k < cnt; k++, gDwCur = (gDwCur + 1) % n) {
				uint32_t d = q[gDwCur * 8];
				if ((d & 0xff) != 0x04) continue;
				uint32_t src = (d >> 8) & 0xff;
				if (src == 0x3c) gDwIv[0]++; else if (src == 0x57) gDwIv[1]++; else if (src == 0x23) gDwIv[2]++; else gDwIv[3]++;
			}
		}
	}
	__sync_lock_release(&gIhMapBusy);
}
// Serie renoirlab-dw: una muestra por segundo (cada 3 s pasados 30 s) hasta ~1700 caracteres.
static char gDwSeries[1900];
static size_t gDwLen;
static volatile uint32_t gDwSp, gDwRp, gDwDirect, gDwRc, gDwFix, gDwFlip, gDwFlipRc;
struct DispWakeSt { uint64_t masterMs, lastFixS, ivMarkS, lastFlipS, lastSampS; unsigned fixN, directN, pub, flipN; uint32_t ivMark; };
static volatile uint64_t gAccelPipe;     // AMDAccelDisplayPipe* (= amtrPtr - 0x410); lo aprende rceTxnHb ('amtr')
static bool gBar5Ok(uint32_t idx) { return gBar5 && gBar5Len > idx; }
// Paso de despertar de dispFixThread: espera MASTER_EN estable 500 ms y, si faltan INT_EN b0/b12 de OTG0,
// setPipe(0)+setPipe(1) (<=1 cada 3 s, <=10 por despertar); tras 2 intentos, escritura directa (<=5).
static void dispWakeStep(IOService *svc, uint64_t nowS, DispWakeSt *st)
{
	const uint32_t B = 0x34C0, GS = B + 0x1b8a, CTL = B + 0x1B41, FL = B + 0x620;
	if (!gBar5Ok(GS + 0x200)) return;
	volatile uint32_t *r = gBar5;
	uint32_t ctl = r[CTL], gs = r[GS];
	if (ctl == 0xffffffffu || gs == 0xffffffffu) return;
	ihCursor(r);                                  // v57b: cada ronda, para que "0 IV 23 en 3 s" sea fiable
	if (gDwIv[2] != st->ivMark || !st->ivMarkS) { st->ivMark = gDwIv[2]; st->ivMarkS = nowS; }
	uint64_t ms = mach_absolute_time() / 1000000ULL;
	if (!(ctl & 1)) st->masterMs = 0; else if (!st->masterMs) st->masterMs = ms;
	bool stable = st->masterMs && ms - st->masterMs >= 500;
	if (stable && (gs & 0x1001u) != 0x1001u && gSleeping) repSite(RP_S_DSP1);
	if (stable && (gs & 0x1001u) != 0x1001u && !gSleeping) {
		if (st->fixN < 10 && nowS >= st->lastFixS + 3) {
			st->lastFixS = nowS; st->fixN++; gDwFix++;
			if (!gNoDispReg && !rceAreReg(svc) && !__sync_lock_test_and_set(&gDispBusy, 1)) {
				uint32_t rc = rceRegPipe(svc);
				gDwRp++;
				if (rc == 0) gDispRegOk++; else { gDispRegErr++; gDispRegRc = (int64_t)rc; }
				__sync_lock_release(&gDispBusy);
			}
			// 2o intento: setPipe(0) dos veces (por si el arranque dejo un enable de mas) y luego (1)
			uint32_t a = rceSetPipe(svc, 0);
			if (st->fixN == 2) a = rceSetPipe(svc, 0);
			uint32_t b = rceSetPipe(svc, 1);
			gDwRc = (a << 16) | (b & 0xffff);
			gDwSp++;
			gs = r[GS];
		}
		if (st->fixN >= 2 && st->directN < 5 && (gs & 0x1001u) != 0x1001u && r[CTL] != 0xffffffffu) {
			r[GS] = (gs | 0x1001u) & ~((1u << 4) | (1u << 16));   // sin bits EVENT_CLEAR
			st->directN++; gDwDirect++;
			gs = r[GS];
		}
	}
	// Flip (04.23): con b0/b12 encendidos, sin IV 23 en >= 3 s y pipe conocido, ciclo 0->1 de los handles
	// pipe+0x390/+0x398 (AMDAccelDisplayPipe::enableTransactionInterrupt: fb->vt[0xae0](fb, h, 1)).
	// Max 1 cada 3 s y 4 por despertar.
	if (stable && (gs & 0x1001u) == 0x1001u && gAccelPipe && gSleeping && st->flipN < 4
	    && nowS >= st->ivMarkS + 3 && nowS >= st->lastFlipS + 3) repSite(RP_S_DSP2);
	if (stable && (gs & 0x1001u) == 0x1001u && gAccelPipe && !gSleeping && st->flipN < 4
	    && nowS >= st->ivMarkS + 3 && nowS >= st->lastFlipS + 3) {
		uint64_t pipe = gAccelPipe;
		// v57c: una transaccion en curso NO lo impide: tras >= 3 s sin IV 23 (un flip dura ~16 ms) esta atascada,
		// y es justo la que hay que desbloquear. Solo se anota (bit 31 de gDwFlipRc).
		bool inflight = *(volatile uint32_t *)(uintptr_t)(pipe + 0x2A4) != 0 || *(volatile uint64_t *)(uintptr_t)(pipe + 0x248) != 0;
		{
			typedef int (*FbIntFn)(void *, void *, uint32_t);
			FbIntFn fn = (FbIntFn)(*(void ***)svc)[0xae0 / 8];
			uint32_t rc = 0;
			for (unsigned k = 0; k < 2; k++) {
				void *h = *(void **)(uintptr_t)(pipe + 0x390 + 8 * k);
				if (!h) continue;
				rc = (rc << 8) | ((uint32_t)fn(svc, h, 0) & 0xff);
				rc = (rc << 8) | ((uint32_t)fn(svc, h, 1) & 0xff);
			}
			gDwFlipRc = rc | (inflight ? 0x80000000u : 0);
			gDwFlip++;
			st->flipN++; st->lastFlipS = nowS;
		}
	}
	if (gs == 0xffffffffu) return;
	// muestra: t:gs/ctl&1/flip/iv3c.57.23.otras/areg,ref0,ref1/sp.rp.dw/rc
	uint64_t rel = nowS - gWakeT;
	if (nowS == st->lastSampS || (rel > 30 && (rel % 3))) return;   // 1 muestra/s aunque la ronda sea de 250 ms
	st->lastSampS = nowS;
	uint8_t *p = (uint8_t *)svc;
	if (gDwLen < 1700 && gDwLen + 70 < sizeof(gDwSeries)) {
		int o = snprintf(gDwSeries + gDwLen, sizeof(gDwSeries) - gDwLen, "%u:%x/%x/%x/%x.%x.%x.%x/%u%u%u/%u.%u.%u.%u/%x.%x;",
		                 (unsigned)rel, gs, r[CTL] & 1, r[FL], gDwIv[0], gDwIv[1], gDwIv[2], gDwIv[3],
		                 rceAreReg(svc), *(uint64_t *)(p + 0x89c0) != 0, *(uint64_t *)(p + 0x89f0) != 0,
		                 gDwSp, gDwRp, gDwDirect, gDwFlip, gDwRc, gDwFlipRc);
		if (o > 0) gDwLen += (size_t)o;
	}
	static const unsigned th[4] = { 6, 15, 30, 60 };
	if (st->pub < 4 && rel >= th[st->pub]) {
		st->pub++;
		if (gDwLen >= 1700 && gDwLen < sizeof(gDwSeries) - 2) { gDwSeries[gDwLen] = '+'; gDwSeries[gDwLen + 1] = 0; }
		wakeNv("renoirlab-dw", gDwSeries, sizeof(gDwSeries));
	}
}

static void dispFixThread(void *, wait_result_t)
{
	if (gNoDispFix) { snprintf(gDisp, sizeof(gDisp), "off"); putNvram("renoirlab-disp", gDisp); return; }
	for (int i = 0; i < 200 && !gFbImg; i++) IOSleep(50);
	if (!gFbImg) { snprintf(gDisp, sizeof(gDisp), "nofbimg"); putNvram("renoirlab-disp", gDisp); return; }
	if (!gDispPatched) { snprintf(gDisp, sizeof(gDisp), "nopatch"); putNvram("renoirlab-disp", gDisp); return; }
	int rounds = 0;
	uint32_t seenWake = gWakeSeq;
	DispWakeSt wst;
	memset(&wst, 0, sizeof(wst));
	for (;;) {
		// v57: tras cada despertar (ventana 120 s) el hilo vuelve a rondar como en boot; fuera de ella
		// duerme mirando solo memoria. Con -rceNoDispWake/-rceNoWakeFix termina como antes (180 rondas).
		bool wkOn = !gNoDispWake && !gNoWakeFix, wk = false;
		if (wkOn) {
			if (gWakeSeq != seenWake) {
				seenWake = gWakeSeq;
				gDispLastReg = 0; gDispLastState = 0;                    // topes de una sola vez
				gDispGs0 = 0xFFFFFFFFu; gDispGs1 = 0xFFFFFFFFu;          // cache del boot
				gDispHookRefs[0] = 0;
				memset(&wst, 0, sizeof(wst));
				gDwSp = gDwRp = gDwDirect = gDwRc = gDwFix = gDwFlip = gDwFlipRc = 0;
				gDwLen = 0; gDwSeries[0] = 0;
				snprintf(gDwSeries, sizeof(gDwSeries), "w=%u|", seenWake); gDwLen = strlen(gDwSeries);
				ihCursorReset();
			}
			wk = gWakeSeq != 0 && dispWakeWin();
		}
		if (!wk && rounds >= 180) {
			if (!wkOn) break;
			IOSleep(200);
			continue;
		}
		int rd = rounds;
		if (!wk) rounds++;
		IOSleep((wk && uptimeSeconds() - gWakeT < 10) ? 250 : 1000);   // v57b: reaccion mas rapida al despertar
		if (wk && gSleeping) repSite(RP_S_FIX);
		if (wk && gSleeping) continue;               // otra suspension: no tocar MMIO ni objetos
		if (!wk && gQuiet && (rd % 5) != 0) continue;   // quiet: registry walk 1/5 s instead of 1/s
		if (uptimeSeconds() < 6) continue;
		OSDictionary *match = IOService::serviceMatching("AMDRadeonX6000_AmdRadeonFramebuffer");
		if (!match) break;
		OSIterator *iter = IOService::getMatchingServices(match);
		match->release();
		if (!iter) continue;
		IOService *svc = nullptr;
		unsigned n = 0;
		while (n < 4 && (svc = OSDynamicCast(IOService, iter->getNextObject())) != nullptr) {
			n++;
			uint8_t *p = (uint8_t *)svc;
			if (!*(void **)(p + 0x8a28) || !*(void **)(p + 0x8a48) ||
			    !*(void **)(p + 0x8a58) || !*(void **)(p + 0x8a50)) continue;
			gDispFbIdx = p[0x1e0];
			if (gDispHookPipe == 0xFFFFFFFFu) gDispHookPipe = rceDispPipe(svc);
			uint64_t now = uptimeSeconds();
			if (!wk && !gNoDispReg && !rceAreReg(svc) && now >= gDispLastReg + 8) {
				gDispLastReg = now;
				if (!__sync_lock_test_and_set(&gDispBusy, 1)) {
					uint32_t rc = rceRegPipe(svc);
					if (rc == 0) gDispRegOk++; else { gDispRegErr++; gDispRegRc = (int64_t)rc; }
					__sync_lock_release(&gDispBusy);
				}
			}
			if (wk) {
				// despertar: refs y GS siempre frescos (nunca la cache del boot)
				gDispHookRefs[0] = *(uint64_t *)(p + 0x89c0);
				if (gBar5Ok(0x34C0 + 0x1b8a)) gDispGs1 = gBar5[0x34C0 + 0x1b8a];
			}
			if (!wk && now >= gDispLastState + 8 && !(gDispHookRefs[0] && (gDispGs1 & 1u))) {
				gDispLastState = now;
				if (gDispGs0 == 0xFFFFFFFFu) gDispGs0 = rceDispGs();
				gDispStateRc = (int64_t)rceSetPipe(svc, 1);
				gDispState++;
				gDispGs1 = rceDispGs();
			}
			gDispRefs[0] = *(uint64_t *)(p + 0x89b0);
			gDispRefs[1] = *(uint64_t *)(p + 0x89b8);
			gDispRefs[2] = *(uint64_t *)(p + 0x89c0);
			gDispRefs[3] = *(uint64_t *)(p + 0x89e0);
			gDispRefs[4] = *(uint64_t *)(p + 0x89f0);
			gDispRefs[5] = *(uint64_t *)(p + 0x89c8);
			if (gDispGs1 == 0xFFFFFFFFu) gDispGs1 = rceDispGs();
			if (wk) dispWakeStep(svc, now, &wst);
			break;
		}
		iter->release();
		rceDispAgdc();
		// Publishing walks IODTNVRAM (serviceMatching + setProperty) and IOLogs; keep it at one
		// write every 5 s so enabling NVRAM does not add boot/run load.
		static uint64_t lastDispPub;
		if (uptimeSeconds() >= lastDispPub + 5) { lastDispPub = uptimeSeconds(); rceDispPublish(); }
	}
	rceDispPublish();
}

// ---------------------------------------------------------------------------------------------
// Framebuffer interrupt-event delivery counter (2026-12-10 12:50).
// The 12:37 dump located the starvation in WindowServer's frame pacing (a frame every 682 ms while
// VBlank ran at 58/s) and the 12:47 boot proved Apple never clears the OTG VSTARTUP/VUPDATE event
// bits. The remaining unknown is the rate at which the *framebuffer* actually receives its vertical
// interrupt events: HandleVerticalBlankInterrupt loads the AmdInterruptEvent at fb+0x89b0 and calls
// its notifyCallback (X6KFB 0x39770), so counting those calls per event object measures the tick
// WindowServer's display link is fed with. If that is ~58/s the kernel is delivering and the limit is
// above us; if it is ~5/s the registration/enable of the FB events is the bug.
static volatile uint32_t gNbCount[4];       // 0 VBlank event, 1 VUpdate event, 2 VSync event, 3 other
static volatile uint64_t gNbLastTs, gNbGapSum;
static volatile uint32_t gNbGapMax, gNbGapN;
extern "C" uint64_t gNbCont;
uint64_t gNbCont;
extern "C" void rceNbStub(void);
extern "C" void rceNbTick(void *ev);
__asm__(
	".text\n"
	".globl _rceNbStub\n"
	"_rceNbStub:\n"
	"\tpushq %rbp\n\tmovq %rsp, %rbp\n\tpushq %r15\n\tpushq %r14\n\tpushq %r12\n\tpushq %rbx\n"
	"\tmovq %rdi, %rbx\n"
	"\tpushq %rsi\n\tpushq %rdi\n"
	"\tcallq _rceNbTick\n"
	"\tpopq %rdi\n\tpopq %rsi\n"
	"\tjmpq *_gNbCont(%rip)\n");

extern "C" void rceNbTick(void *ev)
{
	int idx = 3;
	if (ev) {
		uint64_t e = (uint64_t)(uintptr_t)ev;
		// Two candidate layouts are possible for the PipeInterruptTableEntry slots: the handler
		// HandleVerticalBlankInterrupt reads fb+0x89B0, while registerPipeInterruptHelper stores the
		// event at slot+8. Accept BOTH so the counter cannot be invalidated by that ambiguity; the
		// raw pointers go to the dump as nbev=[...] so the real layout is observed, not assumed.
		if (gFbObjV) {
			uint64_t cand[6];
			cand[0] = *(volatile uint64_t *)(gFbObjV + 0x89B0);   // VBlank: handler view
			cand[1] = *(volatile uint64_t *)(gFbObjV + 0x89B8);   // VBlank: slot+8 view
			cand[2] = *(volatile uint64_t *)(gFbObjV + 0x89E0);   // VUpdate: slot view
			cand[3] = *(volatile uint64_t *)(gFbObjV + 0x89E8);   // VUpdate: slot+8 view
			cand[4] = *(volatile uint64_t *)(gFbObjV + 0x89C8);   // VSync: slot view
			cand[5] = *(volatile uint64_t *)(gFbObjV + 0x89D0);   // VSync: slot+8 view
			for (int c = 0; c < 6; c++) if (cand[c] && e == cand[c]) { idx = c / 2; break; }
		}
	}
	gNbCount[idx]++;
	if (idx == 0) {
		uint64_t now = mach_absolute_time();
		if (gNbLastTs) {
			uint32_t gap = (uint32_t)((now - gNbLastTs) / 1000000ULL);
			gNbGapSum += gap;
			if (gap > gNbGapMax) gNbGapMax = gap;
			gNbGapN++;
		}
		gNbLastTs = now;
	}
}

extern "C" __attribute__((noreturn)) void rceViNoop(void);
__asm__(
	".text\n"
	".globl _rceViNoop\n"
	"_rceViNoop:\n"
	"\txorl %eax, %eax\n"
	"\tretq\n");

static bool patchNotifyCounter(char *dbg, size_t dbgLen)
{
	static const uint8_t stock[11] = { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x53 };
	gNbCont = gFbImg + 0x3977EULL;      // original continuation: movb 0xd8(%rdi),%al
	return rcePatchJump(gFbImg + 0x39770ULL, stock, sizeof(stock), (void *)(uintptr_t)&rceNbStub, dbg, dbgLen);
}

static bool patchDispFix(uint64_t collectionBase, char *dbg, size_t dbgLen)
{
	if (gNoDispFix) { snprintf(dbg, dbgLen, "off"); return true; }
	gFbImg = collectionBase + kFbCollectionVmaddr;
	gSetPipeCont = gFbImg + 0xADCEULL;
	static const uint8_t stock[12] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x56, 0x53, 0x89, 0xF0, 0x48, 0x89, 0xFB
	};
	bool ok = rcePatchJump(gFbImg + 0xADC2ULL, stock, sizeof(stock),
	                       (void *)(uintptr_t)&rceDispSetPipeStub, dbg, dbgLen);
	if (ok) gDispPatched = 1;
	char tdbg[80] = {0};
	bool txnOk = patchTxnHook(tdbg, sizeof(tdbg));
	char m[160];
	snprintf(m, sizeof(m), "txnfix:%s%s", txnOk ? "ok " : "FAIL ", tdbg);
	accMark(m);
	char ndbg[80] = {0};
	bool nbOk = patchNotifyCounter(ndbg, sizeof(ndbg));
	snprintf(m, sizeof(m), "nbcnt:%s%s", nbOk ? "ok " : "FAIL ", ndbg);
	accMark(m);
	// 13:05: AmdFbPresenter::setVUpdateVBlankInterval (X6KFB 0x2C148) computes presenter+0xF0, the
	// extra interval added to the transaction target (presenter+0x58 = 0x48 + 0xF0). It derives it
	// from the mode timing we feed the HAL: (interval + 0xCC - 2) * 0xD0. The 682-1101 ms gap between
	// presented frames matches that interval, so this no-op keeps 0xF0 at 0 and the presenter uses the
	// natural line-count target (presenter+0x50) instead. Escape -rceNoViFix.
	if (!bootArg("-rceNoViFix")) {
		static const uint8_t vis[12] = { 0x55, 0x48, 0x89, 0xE5, 0x53, 0x50, 0x48, 0x89, 0xFB, 0x48, 0x8B, 0x8B };
		// stock bytes verified from the listing: push rbp; mov rbp,rsp; push rbx; push rax; mov rdi,rbx;
		static const uint8_t vis2[12] = { 0x55, 0x48, 0x89, 0xE5, 0x53, 0x50, 0x48, 0x89, 0xFB, 0x48, 0x8B, 0x87 };
		char vdbg[80] = {0};
		bool viOk = rcePatchJump(gFbImg + 0x2C148ULL, vis2, sizeof(vis2),
		                         (void *)(uintptr_t)&rceViNoop, vdbg, sizeof(vdbg));
		(void)vis;
		snprintf(m, sizeof(m), "vifix:%s%s", viOk ? "ok " : "FAIL ", vdbg);
		accMark(m);
	}
	return ok;
}


// Software VBlank fallback (2026-12-09 13:35). The 13:17 boot proved manual
// pipe-interrupt registration works (refs set, AGDC enabled, 4 clients) but the
// hardware enable still left VSTARTUP_INT_EN = 0 and gs unchanged. Until the
// TTL/MCIL enable path is fixed, poll the DCN global-sync events, acknowledge
// them and invoke Apple's own VBlank/VUpdate handlers: that runs the
// accelerator's display-transaction callbacks exactly like a real interrupt,
// without depending on IH routing. If Apple later enables the native IRQ
// (INT_EN bit 0/12), that direction is skipped automatically.
static void swVblankThread(void *, wait_result_t)
{
	if (gNoSwVblank) return;
	while (!gFbImg) IOSleep(200);   // start as soon as the display class is patched
	IOMemoryMap *map = nullptr;
	for (int i = 0; i < 60 && !map; i++) {
		IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, findIgpu());
		if (pci) map = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress5);
		if (!map) IOSleep(200);
	}
	if (!map) return;
	volatile uint32_t *r = (volatile uint32_t *)(uintptr_t)map->getVirtualAddress();
	IOService *fb = nullptr;
	for (int i = 0; i < 120 && !fb; i++) {
		OSDictionary *m = IOService::serviceMatching("AMDRadeonX6000_AmdRadeonFramebuffer");
		if (!m) break;
		OSIterator *it = IOService::getMatchingServices(m);
		m->release();
		if (it) {
			IOService *s = OSDynamicCast(IOService, it->getNextObject());
			if (s) {
				uint8_t *p = (uint8_t *)s;
				if (*(void **)(p + 0x8a28) && *(void **)(p + 0x89b0)) fb = s;
			}
			it->release();
		}
		if (!fb) IOSleep(500);
	}
	if (!fb) { map->release(); return; }
	const uint32_t B = 0x34C0;
	uint64_t lastReport = 0;
	// 2026-12-10 12:45: STOP STEALING FRAME EVENTS FROM APPLE.
	// The boot 12:37 dump showed the display transaction completing in 4 ms (lat pic=4ms/16ms)
	// and the GPU retiring everything offered (stall=0), yet WindowServer committed a frame only
	// every 682 ms (lat gap=682ms) while VBlank ran at 58/s: the display link was starved. This
	// thread was acknowledging the OTG VSTARTUP event 63 times/s -- every frame, before Apple's
	// registered IH handler could look at OTG_GLOBAL_SYNC_STATUS -- so VBlank/VUpdate were cleared
	// out from under the handler that feeds the framebuffer's VBL timestamp to WindowServer.
	// New rule: never clear a fresh event. Only clear one that has stayed set for ~0.5 s (nobody
	// else acknowledging), which keeps the original safety net without stealing frames.
	// Escape -rceSwAck restores the old always-clear behaviour.
	uint32_t stuckB[4] = { 0, 0, 0, 0 }, stuckU[4] = { 0, 0, 0, 0 };
	const uint32_t STALE_POLLS = 250;                  // 250 * 2 ms = 500 ms
	// v57: este hilo no guarda punteros de objetos de Apple (solo el mapa BAR5): en cada despertar
	// reinicia stuckB/stuckU y el temporizador de informe.
	uint32_t seenWake = gWakeSeq;
	for (;;) {
		bool wkOn = !gNoDispWake && !gNoWakeFix;
		if (wkOn && gWakeSeq != seenWake) {
			seenWake = gWakeSeq;
			for (int k = 0; k < 4; k++) stuckB[k] = stuckU[k] = 0;
			lastReport = 0;
		}
		if (!dispWin(300)) { if (!wkOn) break; IOSleep(100); continue; }
		if (wkOn && gSleeping) repSite(RP_S_VBL);
		if (wkOn && gSleeping) { IOSleep(100); continue; }
		IOSleep(2);
		uint32_t active = 0;
		for (uint32_t n = 0; n < 4; n++) {
			const uint32_t off = B + 0x1b8a + 0x80 * n;
			uint32_t gs = r[off];
			if (gs & (1u << 2)) {
				gSwSeenBlank++;
				active = 1;
				if (gSwAck || ++stuckB[n] >= STALE_POLLS) {
					if (gSwAck) r[off] = gs | (1u << 4);   // VSTARTUP_EVENT_CLEAR (legacy)
					else { r[off] = (1u << 4); gSwStaleBlank++; }
					gSwBlank++;
					stuckB[n] = 0;
				}
			}
			else stuckB[n] = 0;
			if (gs & (1u << 14)) {
				gSwSeenUpdate++;
				active = 1;
				if (gSwAck || ++stuckU[n] >= STALE_POLLS) {
					if (gSwAck) r[off] = gs | (1u << 16);  // VUPDATE_NO_LOCK_EVENT_CLEAR (legacy)
					else { r[off] = (1u << 16); gSwStaleUpdate++; }
					gSwUpdate++;
					stuckU[n] = 0;
				}
			}
			else stuckU[n] = 0;
		}
		gSwActive = active;
		if (active && uptimeSeconds() >= lastReport + 2) {
			lastReport = uptimeSeconds();
			char b[128];
			snprintf(b, sizeof(b), "sw=%u/%u seen=%u/%u stale=%u/%u act=%u gs=%x t=%llu",
			         gSwBlank, gSwUpdate, gSwSeenBlank, gSwSeenUpdate, gSwStaleBlank, gSwStaleUpdate,
			         gSwActive, r[B + 0x1b8a], (unsigned long long)uptimeSeconds());
			putNvram("renoirlab-swvb", b);
			IOLog(RCE_TAG "swvb %s\n", b);
		}
	}
	map->release();
}


// ---------------------------------------------------------------------------
// Accelerated display-pipe transaction completion (2026-12-10 09:50).
//
// With the DCN display HAL active the first image appears (logo, progress bar, pointer)
// but the machine freezes a few seconds later. Static analysis of the shipped kexts gives
// the accelerated flip lifecycle:
//
//   WindowServer -> IOAccelDisplayPipe2 / AMDAccelDisplayPipe::executeTransaction (X5000 0xFFC8)
//     -> AMDHWDisplay::getDisplayPipeTransactionFlip      (vtable +0x198, X5000 0x4FE82)
//        -> writeFlipParameters                           (vtable +0x230)  [driver flip= counter]
//     -> IOFramebuffer::setAttribute('amtr', &pipe->0x410) (X6KFB setAttribute 0x357C)
//     -> AmdFbPresenter::handleTransactions                (X6KFB 0x2B66A)
//     -> [VUpdate/VBlank] AmdFbPresenter::transactionVUpdateHandler (X6KFB 0x2AFF4)
//          - applies the pending transaction to the DCN registers
//          - notifyCallback() on the FB-level 'inxt' AmdInterruptEvent
//            (AMDAccelDisplayPipe::initializeTransaction registered
//             AMDAccelDisplayPipe::processTransactionInterrupt on it)
//          -> IOAccelDisplayPipe::signalTransactionInterrupt -> the transaction stamp advances.
//
// The FB-level 'inxt' event is found with IAmdInterruptManager::findInterrupt (vtable +0x150)
// using (fbIndex, 'inxt'); the manager is framebuffer+0x8A58. The FB-level VUpdate/VBlank
// events ('vbl ', 'vblx') are looked up the same way by AmdRadeonFramebuffer::
// registerPipeInterrupts, so the driver's areg=1/refs!=0 only ever proved the *registration*,
// not that the IH -> hardware event -> FB-level event chain was dispatching to the presenter.
//
// If that chain never reaches the presenter (or AMDAccelDisplayMachine never ran
// initializeTransaction, whose gate is pipe->0x35d/0x35f), no VUpdate is processed, the
// transaction never completes and WindowServer waits for its stamp while the last console
// frame stays on screen. This thread rebuilds exactly the missing Apple steps with Apple's
// own functions (each step idempotent, stock-byte-verified patch for the one hook):
//   1) presenter has no pipe-interrupt refs  -> enableTransactions()    (X6KFB 0x2AD68);
//   2) accel pipe has no 'inxt' registration -> initializeTransaction() (X5000 0xFBD8);
//   3) a flip is pending                     -> transactionVUpdateHandler() and, if the accel
//      pipe still has a pending completion, notify the 'inxt' event (the same call the
//      presenter makes from its VUpdate handler).
// Escape: -rceNoTxnFix.

static bool      gNoTxnFix;              // -rceNoTxnFix
static volatile uint32_t gTxnHb;         // accelerated flips handed to the FB presenter
static volatile uint32_t gTxnEnCalls, gTxnEnRc, gTxnInCalls, gTxnInRc;
static volatile uint32_t gTxnUpd, gTxnNotify, gTxnPendSeen;
static volatile uint32_t gTxnEvtH, gTxnEvtD8, gTxnPipe390, gTxnPipe3a8;
static volatile uint32_t gTxnPresRefs, gTxnPathOn, gTxnPathForced;
static volatile uint32_t gTxnWsaa, gTxnEvtP;
static volatile uint32_t gTxnPic;         // AMDAccelDisplayPipe::processTransactionInterrupt entries
static volatile uint32_t gTxnArm;         // pipe+0x2A4: base-class "transaction in flight" flag
static volatile uint32_t gTxnCur;         // pipe+0x248 != 0 (base current transaction)
static volatile uint32_t gTxnHbT0, gTxnHbTN;

// Frame pacing / present latency (2026-12-10 12:25). The counters showed WindowServer handing a
// flip to the presenter only ~0.85 times/s while the GPU retired 13.7 command buffers/s and the CPU
// was at full speed. These timestamps split that 1.2 s per frame into its two halves:
//   gap  = time between two handleTransactions entries   -> how often a frame is handed over
//   lat  = time from handleTransactions to the matching processTransactionInterrupt
//          -> how long the completion path takes once the frame is handed over
// gap ~1200 ms + lat ~5 ms  => the system renders slowly (GPU/CPU work per frame).
// gap ~1200 ms + lat ~1200 ms => the display completion arrives late (transaction/stamp path).
// 2026-12-10 13:05: the presenter paces transactions from presenter+0xF0, a time interval computed by
// AmdFbPresenter::setVUpdateVBlankInterval from (interval + presenter+0xCC - 2) * presenter+0xD0, i.e.
// from the display timing our HAL reports. processTransactions1stPass then targets
// presenter+0x58 = presenter+0x48 + 0xF0. If that interval came out as ~1 s it explains the measured
// 682-1101 ms gap between frames exactly. We publish what we see and clamp it to 0 (the "no extra
// interval" path the same function takes for VRR states), which makes the target the natural
// presenter+0x50 value.
static volatile uint64_t gViFirst, gViMax, gViTgt, gViTgtMax, gViD0;
static volatile uint32_t gViClr, gViCnt;
static volatile uint64_t gTxnHbTs;
static volatile uint64_t gTxnHbGapSum, gTxnPicLatSum;
static volatile uint32_t gTxnHbGapMax, gTxnHbGapN, gTxnPicLatMax, gTxnPicLatN;
static volatile bool gTxnWaitPic;
static char gTxn[560];

extern "C" uint64_t gTxnHbCont;
uint64_t gTxnHbCont;
extern "C" void rceTxnHbStub(void);
extern "C" void rceTxnHb(void *presenter, void *amtr);
static void pantTxnHook(void);   // ficha 0020 (b): disparo C de P1 (no-op sin -rcePantalla)
__asm__(
	".text\n"
	".globl _rceTxnHbStub\n"
	"_rceTxnHbStub:\n"
	"\tpushq %rbp\n\tmovq %rsp, %rbp\n\tpushq %r15\n\tpushq %r14\n\tpushq %r13\n\tpushq %r12\n"
	"\tpushq %rdi\n\tpushq %rsi\n"
	"\tcallq _rceTxnHb\n"
	"\tpopq %rsi\n\tpopq %rdi\n"
	"\tjmpq *_gTxnHbCont(%rip)\n");

extern "C" void rceTxnHb(void *presenter, void *amtr)
{
	(void)presenter;
	uint32_t t = (uint32_t)uptimeSeconds();
	if (!gTxnHbT0) gTxnHbT0 = t;
	gTxnHbTN = t;
	uint64_t hnow = mach_absolute_time();
	if (gTxnHbTs) {
		uint32_t gap = (uint32_t)((hnow - gTxnHbTs) / 1000000ULL);
		gTxnHbGapSum += gap;
		if (gap > gTxnHbGapMax) gTxnHbGapMax = gap;
		gTxnHbGapN++;
	}
	gTxnHbTs = hnow;
	gTxnWaitPic = true;
	__sync_add_and_fetch(&gTxnHb, 1);
	pantTxnHook();   // ficha 0020 (b): copia estatica del primer flip a P1.C (sin locks/allocs/NVRAM)
	// The FB setAttribute('amtr') path is the only caller of this function and passes
	// &AMDAccelDisplayPipe::0x410, the _AMD_PIPE_TRANSACTION handed over by executeTransaction.
	if (amtr) gAccelPipe = (uint64_t)((uintptr_t)amtr - 0x410ULL);
}

extern "C" uint64_t gTxnPicCont;
uint64_t gTxnPicCont;
extern "C" void rceTxnPicStub(void);
extern "C" void rceTxnPic(void *pipe, void *arg);
__asm__(
	".text\n"
	".globl _rceTxnPicStub\n"
	"_rceTxnPicStub:\n"
	"\tpushq %rbp\n\tmovq %rsp, %rbp\n\tpushq %r15\n\tpushq %r14\n\tpushq %rbx\n"
	"\tsubq $0x28, %rsp\n"
	"\tpushq %rdi\n\tpushq %rsi\n"
	"\tcallq _rceTxnPic\n"
	"\tpopq %rsi\n\tpopq %rdi\n"
	"\tjmpq *_gTxnPicCont(%rip)\n");

extern "C" void rceTxnPic(void *pipe, void *arg)
{
	(void)arg;
	if (gTxnWaitPic && gTxnHbTs) {
		uint32_t lat = (uint32_t)((mach_absolute_time() - gTxnHbTs) / 1000000ULL);
		gTxnPicLatSum += lat;
		if (lat > gTxnPicLatMax) gTxnPicLatMax = lat;
		gTxnPicLatN++;
		gTxnWaitPic = false;
	}
	__sync_add_and_fetch(&gTxnPic, 1);
	if (pipe) {
		gTxnArm = *(volatile uint32_t *)((uint8_t *)pipe + 0x2A4);
		gTxnCur = *(volatile uint64_t *)((uint8_t *)pipe + 0x248) != 0;
		gAccelPipe = (uint64_t)(uintptr_t)pipe;
	}
}

static bool patchTxnHook(char *dbg, size_t dbgLen)
{
	if (gNoTxnFix) { snprintf(dbg, dbgLen, "off"); return true; }
	gTxnHbCont = gFbImg + 0x2B66AULL + 12;
	static const uint8_t stock[12] = {
		0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54
	};
	char d1[64] = {0};
	bool a = rcePatchJump(gFbImg + 0x2B66AULL, stock, sizeof(stock),
	                      (void *)(uintptr_t)&rceTxnHbStub, d1, sizeof(d1));
	// Completion entry: AMDAccelDisplayPipe::processTransactionInterrupt is what the 'inxt'
	// notifyCallback invokes; counting it separates "handler never invoked" from "invoked but
	// signalTransactionInterrupt gated off (pipe+0x2A4 == 0)".
	char d2[64] = {0};
	bool b = false;
	if (a && gX5kImg) {
		gTxnPicCont = (uint64_t)(uintptr_t)gX5kImg + 0xFD20ULL + 13;
		static const uint8_t pic[13] = {
			0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x53, 0x48, 0x83, 0xEC, 0x28
		};
		b = rcePatchJump((uint64_t)(uintptr_t)gX5kImg + 0xFD20ULL, pic, sizeof(pic),
		                 (void *)(uintptr_t)&rceTxnPicStub, d2, sizeof(d2));
	}
	snprintf(dbg, dbgLen, "hb=%s pic=%s", a ? "ok" : d1, b ? "ok" : (a ? d2 : "skip"));
	return a && b;
}

// IAmdInterruptManager::findInterrupt(index, type) and IAmdInterruptEvent notifications.
static void *rceTxnEvent(void *mgr, uint32_t fbIdx, uint32_t type)
{
	if (!mgr) return nullptr;
	void **vt = *(void ***)mgr;
	if (!vt || !vt[0x150 / 8]) return nullptr;
	return ((void *(*)(void *, uint32_t, uint32_t))vt[0x150 / 8])(mgr, fbIdx, type);
}
static uint32_t rceTxnEvtHandlers(void *evt)
{
	if (!evt) return 0;
	void **vt = *(void ***)evt;
	if (!vt || !vt[0x1D0 / 8]) return 0;
	return ((uint32_t (*)(void *))vt[0x1D0 / 8])(evt);
}
static void rceTxnNotify(void *evt)
{
	if (!evt) return;
	void **vt = *(void ***)evt;
	if (!vt || !vt[0x168 / 8]) return;                             // AmdInterruptEvent::notifyCallback(void*)
	if (*(volatile uint8_t *)((uint8_t *)evt + 0xD8) & 2) return;  // deferred-only: needs the IRQ path
	((void (*)(void *, uint64_t))vt[0x168 / 8])(evt, 0);
}

static void rceTxnPublish(void)
{
	snprintf(gTxn, sizeof(gTxn),
	         "hb=%u@%u..%u en=%u/%x in=%u/%x up=%u nt=%u pend=%u h=%u d8=%x p390=%x p3a8=%x "
	         "prefs=%x path=%u/%u wsaa=%x ev=%x pic=%u arm=%x cur=%x x5=%llx "
	         "lat=[gap=%ums/%ums n=%u pic=%ums/%ums n=%u] "
	         "vi=[f0=%llu/%llu n=%u tgt=%llu/%llu d0=%llu cnt=%x]",
	         gTxnHb, gTxnHbT0, gTxnHbTN, gTxnEnCalls, gTxnEnRc, gTxnInCalls, gTxnInRc,
	         gTxnUpd, gTxnNotify, gTxnPendSeen,
	         gTxnEvtH, gTxnEvtD8, gTxnPipe390, gTxnPipe3a8, gTxnPresRefs, gTxnPathOn, gTxnPathForced,
	         gTxnWsaa, gTxnEvtP, gTxnPic, gTxnArm, gTxnCur,
	         (unsigned long long)(gAccelPipe && gX5kImg ? gAccelPipe - (uintptr_t)gX5kImg : 0),
	         (unsigned)(gTxnHbGapN ? gTxnHbGapSum / gTxnHbGapN : 0), gTxnHbGapMax, gTxnHbGapN,
	         (unsigned)(gTxnPicLatN ? gTxnPicLatSum / gTxnPicLatN : 0), gTxnPicLatMax, gTxnPicLatN,
	         (unsigned long long)gViFirst, (unsigned long long)gViMax, gViClr,
	         (unsigned long long)gViTgt, (unsigned long long)gViTgtMax,
	         (unsigned long long)gViD0, gViCnt);
	putNvram("renoirlab-txn", gTxn);
}

static void txnAssistThread(void *, wait_result_t)
{
	if (gNoTxnFix) { snprintf(gTxn, sizeof(gTxn), "off"); return; }
	for (int i = 0; i < 400 && !gFbImg; i++) IOSleep(50);
	if (!gFbImg) { snprintf(gTxn, sizeof(gTxn), "nofbimg"); return; }
	IOService *fb = nullptr;
	for (int i = 0; i < 600 && !fb; i++) {
		OSDictionary *m = IOService::serviceMatching("AMDRadeonX6000_AmdRadeonFramebuffer");
		if (!m) break;
		OSIterator *it = IOService::getMatchingServices(m);
		m->release();
		if (it) {
			IOService *s = OSDynamicCast(IOService, it->getNextObject());
			if (s && *(void **)((uint8_t *)s + 0x8A28) && *(void **)((uint8_t *)s + 0x8A58)) fb = s;
			it->release();
		}
		if (!fb) IOSleep(250);
	}
	if (!fb) { snprintf(gTxn, sizeof(gTxn), "nofb"); return; }
	uint8_t *p = (uint8_t *)fb;
	uint32_t fbIdx = p[0x1E0];
	uint64_t lastEnable = 0, lastInit = 0, lastWork = 0, lastPub = 0, lastNotif = 0;
	// v57: topes de una sola vez relativos a cada despertar (los contadores globales no se tocan)
	uint32_t enBase = 0, inBase = 0, updBase = 0, notifBase = 0, seenWake = gWakeSeq;
	for (;;) {
		bool wkOn = !gNoDispWake && !gNoWakeFix;
		if (wkOn && gWakeSeq != seenWake) {
			seenWake = gWakeSeq;
			lastEnable = lastInit = lastWork = lastPub = lastNotif = 0;
			enBase = gTxnEnCalls; inBase = gTxnInCalls; updBase = gTxnUpd; notifBase = gTxnNotify;
			// gAccelPipe se conserva: solo se aprende en 'amtr' (ya con flips) y el pipe vive lo que el acelerador
			// volver a resolver el framebuffer (mismas validaciones que en boot), hasta ~10 s
			fb = nullptr;
			if (gSleeping) repSite(RP_S_TXN1);
			for (int i = 0; i < 40 && !fb && !gSleeping; i++) {
				OSDictionary *m = IOService::serviceMatching("AMDRadeonX6000_AmdRadeonFramebuffer");
				if (!m) break;
				OSIterator *it = IOService::getMatchingServices(m);
				m->release();
				if (it) {
					IOService *s = OSDynamicCast(IOService, it->getNextObject());
					if (s && *(void **)((uint8_t *)s + 0x8A28) && *(void **)((uint8_t *)s + 0x8A58)) fb = s;
					it->release();
				}
				if (!fb) IOSleep(250);
			}
			p = fb ? (uint8_t *)fb : nullptr;
			if (p) fbIdx = p[0x1E0];
		}
		if (!dispWin(300)) { if (!wkOn) break; IOSleep(100); continue; }
		if (wkOn && gSleeping) repSite(RP_S_TXN2);
		if (wkOn && (gSleeping || !p)) { IOSleep(100); continue; }
		IOSleep(1);
		uint64_t now = uptimeSeconds();
		uint64_t nowMs = mach_absolute_time() / 1000000ULL;
		void *presenter = *(void **)(p + 0x8A28);
		void *mgr = *(void **)(p + 0x8A58);
		void *path = *(void **)(p + 0x81C8);
		uint64_t pipe = gAccelPipe;
		gTxnPipe390 = pipe ? (uint32_t)(*(volatile uint64_t *)(uintptr_t)(pipe + 0x390) != 0) : 0xFFFFFFFFu;
		gTxnPipe3a8 = pipe ? (uint32_t)(*(volatile uint8_t *)(uintptr_t)(pipe + 0x3A8) & 1) : 0xFFFFFFFFu;
		gTxnPresRefs = presenter
		    ? ((uint32_t)(*(uint64_t *)((uint8_t *)presenter + 0x158) != 0)
		       | ((uint32_t)(*(uint64_t *)((uint8_t *)presenter + 0x160) != 0) << 1))
		    : 0xFFFFFFFFu;
		gTxnPathOn = path ? (uint32_t)(*(uint8_t *)((uint8_t *)path + 0x719) & 1) : 0xFFFFFFFFu;
		gTxnWsaa = *(uint32_t *)(p + 0x1E4) & 0xF;                 // eAMDWindowServerActiveAttributeState
		gTxnEvtP = presenter ? (uint32_t)(*(uint64_t *)((uint8_t *)presenter + 0x148) != 0) : 0xFFFFFFFFu;
		if (presenter) {
			uint64_t f0 = *(volatile uint64_t *)((uint8_t *)presenter + 0xF0);
			uint64_t tgt = *(volatile uint64_t *)((uint8_t *)presenter + 0x50)
			             - *(volatile uint64_t *)((uint8_t *)presenter + 0x48);
			if (f0) { if (!gViFirst) gViFirst = f0; if (f0 > gViMax) gViMax = f0; gViClr++; }
			if (tgt) { if (!gViTgt) gViTgt = tgt; if (tgt > gViTgtMax) gViTgtMax = tgt; }
			gViD0 = *(volatile uint64_t *)((uint8_t *)presenter + 0xD0);
			gViCnt = *(volatile uint32_t *)((uint8_t *)presenter + 0x16AC);
		}
		// The presenter handlers and the 'amtr' flip path are gated by the display path online
		// bit (X6KFB initializeFixedDisplayBinding sets it from the timing path's initialised
		// flag). If it ended up 0 the whole VUpdate/transaction path is dead while scanout works.
		if (path && gTxnPathOn == 0 && now >= 10 && (gSwUpdate > 50 || gSwBlank > 50)) {
			*(volatile uint8_t *)((uint8_t *)path + 0x719) |= 1;
			void *path2 = *(void **)(p + 0x81D0);
			if (path2) *(volatile uint8_t *)((uint8_t *)path2 + 0x719) |= 1;
			gTxnPathForced++;
			gTxnPathOn = (uint32_t)(*(uint8_t *)((uint8_t *)path + 0x719) & 1);
		}
		// 1) Presenter transaction handlers (Apple installs them from setAttribute('wsrv')).
		if (presenter && gTxnPresRefs != 0xFFFFFFFFu && (gTxnPresRefs & 3) != 3
		    && now >= lastEnable + 1 && gTxnEnCalls - enBase < 8) {
			lastEnable = now;
			int rc = ((int (*)(void *))((uintptr_t)gFbImg + 0x2AD68ULL))(presenter);
			gTxnEnRc = (uint32_t)rc;
			gTxnEnCalls++;
		}
		// 2) Accelerated display-pipe transaction interrupt (Apple: AMDAccelDisplayMachine::
		//    set_display_mode_and_vram / setWindowServerActiveState -> initializeTransaction).
		if (pipe && gX5kImg && gTxnPipe390 == 0 && now >= lastInit + 1 && gTxnInCalls - inBase < 8) {
			lastInit = now;
			int rc = ((int (*)(void *))((uintptr_t)gX5kImg + 0xFBD8ULL))((void *)(uintptr_t)pipe);
			gTxnInRc = (uint32_t)rc;
			gTxnInCalls++;
		}
		// Base-class state: pipe+0x2A4 is the "transaction in flight" flag that gates
		// IOAccelDisplayPipe::signalTransactionInterrupt, pipe+0x248 the current transaction.
		uint32_t arm = 0;
		if (pipe) {
			arm = *(volatile uint32_t *)(uintptr_t)(pipe + 0x2A4);
			gTxnArm = arm;
			gTxnCur = (uint32_t)(*(volatile uint64_t *)(uintptr_t)(pipe + 0x248) != 0);
		}
		// 3a) Presenter queue: run the handler the VUpdate pipe interrupt would call, only while
		//     the presenter actually has queued transactions (Apple's own cadence).
		uint64_t pendingTx = presenter ? *(uint64_t *)((uint8_t *)presenter + 0xE8) : 0;
		if (pendingTx && nowMs >= lastWork + 8 && gTxnUpd - updBase < 3000) {
			lastWork = nowMs;
			gTxnPendSeen++;
			if (presenter) {
				((void (*)(void *, uint64_t))((uintptr_t)gFbImg + 0x2AFF4ULL))(presenter, 0);
				gTxnUpd++;
			}
		}
		// 3b) Accelerated completion: only when the base class says a transaction is in flight
		//     (otherwise signalTransactionInterrupt does nothing). Rate: <= 60/s, capped.
		if (pipe && arm && nowMs >= lastNotif + 16 && gTxnNotify - notifBase < 4000) {
			lastNotif = nowMs;
			void *inxt = rceTxnEvent(mgr, fbIdx, 0x74786E69u);
			gTxnEvtH = rceTxnEvtHandlers(inxt);
			gTxnEvtD8 = inxt ? *(uint8_t *)((uint8_t *)inxt + 0xD8) : 0xFFFFFFFFu;
			rceTxnNotify(inxt);
			gTxnNotify++;
		}
		if (now >= lastPub + 5) { lastPub = now; rceTxnPublish(); }
	}
	rceTxnPublish();
}

static void startDispFix(void)
{
	if (gNoDispFix) return;
	thread_t th = nullptr;
	if (kernel_thread_start(&dispFixThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
	if (!gNoTxnFix) {
		th = nullptr;
		if (kernel_thread_start(&txnAssistThread, nullptr, &th) == KERN_SUCCESS)
			thread_deallocate(th);
	}
	if (gNoSwVblank) return;
	th = nullptr;
	if (kernel_thread_start(&swVblankThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
}

// ---------------------------------------------------------------------------
// Read-only probe of the HWLibs firmware-type table (RenoirEnable -rceProbeHwLibs).
//
// The kernel keeps the same loaded-kext table that `kmutil showloaded` prints. Its
// declarations are private, but the layouts below were taken from the KDK's
// kernel.dSYM (dwarfdump), not guessed, and the two link-time addresses are fixed
// for this exact kernel build (25G342):
//
//   extern OSKextLoadedKextSummaryHeader *gLoadedKextSummaries;  @0xffffff8000e4ff70
//   extern kmod_info_t *kmod;                                   @0xffffff8000e4ff58
//
//   struct _loaded_kext_summary_header {      // 0x10 bytes
//       uint32_t version, entry_size, numSummaries, reserved;
//       OSKextLoadedKextSummary summaries[0]; // at +0x10
//   };
//   struct _loaded_kext_summary {             // 0x88 bytes
//       char name[64];      // +0x00
//       uuid_t uuid;        // +0x40
//       uint64_t address;   // +0x50  <- image base
//       uint64_t size;      // +0x58
//       ...
//   };
//
// The KASLR slide is measured at run time from the exported `kmod` symbol, so this
// works on every boot without relying on any IOKit object layout or address. The
// probe only reads the table and the lookup code; it writes nothing.

extern "C" kmod_info_t *kmod;

// Binding a private kernel global is normal for kexts in the collection: the same
// mechanism already resolves gIOCatalogue. So read the summaries header directly
// through the symbol instead of reconstructing its address with KASLR math.
static uint64_t findKextBaseByName(const char *needle, uint32_t *outCount,
                                   char *dbg, size_t dbgLen)
{
	RceKextSummaryHeader *hdr = gLoadedKextSummaries;
	if (!hdr) {
		snprintf(dbg, dbgLen, "hdr=null");
		return 0;
	}
	// The header is a kernel heap allocation; only touch it if it is canonical
	// kernel space.
	if ((uintptr_t)hdr < 0xFFFFFF8000000000ULL) {
		snprintf(dbg, dbgLen, "hdr=0x%llx", (unsigned long long)(uintptr_t)hdr);
		return 0;
	}
	uint32_t n = hdr->numSummaries;
	uint32_t es = hdr->entry_size;
	if (outCount) *outCount = n;
	if (es != kSummaryEntrySize || n == 0 || n > 1024) {
		snprintf(dbg, dbgLen, "hdr ver=%u es=0x%x n=%u", hdr->version, es, n);
		return 0;
	}
	const char *base = (const char *)hdr + 0x10;
	for (uint32_t i = 0; i < n; i++) {
		const char *e = base + (size_t)i * es;
		char name[65];
		for (unsigned k = 0; k < 64; k++) name[k] = e[k];
		name[64] = 0;
		if (!hasSubstr(name, needle)) continue;
		uint64_t addr = *(const uint64_t *)(e + kSummaryAddressOffset);
		uint64_t size = *(const uint64_t *)(e + kSummarySizeOffset);
		if (addr < 0xFFFFFF7E00000000ULL || addr >= 0xFFFFFF8100000000ULL) continue;
		if (size < 0x5C2000ULL) continue;   // HWLibs image, table at +0x57A970
		if (*(const volatile uint32_t *)addr != 0xFEEDFACF) continue;
		snprintf(dbg, dbgLen, "n=%u name=%s addr=0x%llx size=0x%llx",
		         n, name, (unsigned long long)addr, (unsigned long long)size);
		return addr;
	}
	snprintf(dbg, dbgLen, "n=%u not-found", n);
	return 0;
}

static void probeHwLibsThread(void *, wait_result_t)
{
	static const uint64_t kTableOff = 0x57A970;   // firmware device-id -> type table
	static const uint64_t kCodeOff  = 0xAE400;    // lookup function window
	static const unsigned kEntries  = 84;

	static char out[768];
	static char dbg[256];
	static char code[96 * 2 + 1];

	uint64_t base = 0;
	uint32_t summaryCount = 0;
	for (int i = 0; i < 120 && !base; i++) {
		base = findKextBaseByName("HWLibs", &summaryCount, dbg, sizeof(dbg));
		if (!base) IOSleep(500);
	}
	if (!base) {
		snprintf(out, sizeof(out), "base=unresolved %s", dbg);
		putNvram("renoirlab-hwlibs2", out);
		gProbeDone = true;
		return;
	}

	int foundIdx = -1;
	unsigned foundType = 0, freeIdx = 0xFFFFFFFFu;
	unsigned e0dev = 0, e0type = 0;
	for (unsigned i = 0; i < kEntries; i++) {
		const volatile uint8_t *e = (const volatile uint8_t *)(base + kTableOff + i * 8);
		unsigned dev = (unsigned)e[0] | ((unsigned)e[1] << 8);
		unsigned type = (unsigned)e[4] | ((unsigned)e[5] << 8) |
		                ((unsigned)e[6] << 16) | ((unsigned)e[7] << 24);
		if (i == 0) { e0dev = dev; e0type = type; }
		if (dev == 0x1636) { foundIdx = (int)i; foundType = type; }
		if (!dev && freeIdx == 0xFFFFFFFFu) freeIdx = i;
	}

	static const char *hex = "0123456789abcdef";
	for (unsigned i = 0; i < 96; i++) {
		uint8_t b = *(const volatile uint8_t *)(base + kCodeOff + i);
		code[2 * i] = hex[b >> 4];
		code[2 * i + 1] = hex[b & 15];
	}
	code[192] = 0;

	snprintf(out, sizeof(out),
	         "base=0x%llx e0=%04x/%u e1636=%d/%u free=%d code=%s",
	         (unsigned long long)base, e0dev, e0type, foundIdx, foundType,
	         (int)freeIdx, code);
	putNvram("renoirlab-hwlibs2", out);
	gProbeDone = true;
}

static void startHwLibsProbe(void)
{
	thread_t th = nullptr;
	if (kernel_thread_start(&probeHwLibsThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
}

class RenoirEnable : public IOService
{
	OSDeclareDefaultStructors(RenoirEnable)
public:
	IOService *probe(IOService *provider, SInt32 *score) override;
};

OSDefineMetaClassAndStructors(RenoirEnable, IOService)

IOService *RenoirEnable::probe(IOService *provider, SInt32 *score)
{
	(void)score;    // rank comes from Info.plist (IOProbeScore 99999)
	// Never claim the device: Apple's controller must, and it is probed right
	// after us because our IOProbeScore is the highest of the candidates.
	if (!gLive || !isRenoir(provider)) return nullptr;

	if (!gIgpuNode) {
		gIgpuNode = provider;
		provider->retain();
	}
	if (!gInjected && !gPropsOff) injectProps(provider);
	if (!gVramForceMB) gVramForceMB = bootArgNum("-rceVramMB");
	if (gVramForceMB) applyVramProps(provider, (uint64_t)gVramForceMB << 20);   // v50
	if (!gStatusWritten) {
		setStatus(provider, gPropsOff ? "props=off" : "props=injected");
		startReporter();
	}
	// v65: compuerta de la carrera de arranque.  xnu prueba TODOS los candidatos de un nub en una sola
	// pasada y en orden de score, y recien despues arranca al ganador (iokit/IOKit/IOService.h:305-315;
	// IOService::probeCandidates -> startCandidate en iokit/Kernel/IOService.cpp), asi que dormir aca
	// retrasa tambien el probe y el start de AMDRadeonX6000Framebuffer, que es el que se nos adelantaba.
	// Solo se espera si la base YA se conoce: a los ~1,1 s, cuando IOPCIFamily publica GFX0, la coleccion
	// todavia no existe y esperar solo atrasaria el arranque sin ganar nada.  Tope 6 s (la suite medida
	// tarda ~2 s); si vence, la marca sale con "!".
	if (!gNoProbeGate && !gProbeGateUsed && gCollBase && !gAccPatchesDone && !gPatchThreadExit) {
		// v65: una sola espera por boot (sin este pestillo, cada pasada de matching sumaria hasta 6 s) y
		// el tope se mide con reloj real: IOSleep puede dormir mas de lo pedido.
		gProbeGateUsed = true;
		uint64_t t0 = 0, t1 = 0, ns = 0;
		clock_get_uptime(&t0);
		unsigned waited = 0;
		while (!gAccPatchesDone && !gPatchThreadExit) {
			IOSleep(5);
			clock_get_uptime(&t1);
			absolutetime_to_nanoseconds(t1 - t0, &ns);
			waited = (unsigned)(ns / 1000000ULL);
			if (waited >= 6000) break;
		}
		gProbeGateMs = waited;
		char w[48];
		snprintf(w, sizeof(w), "probe-wait:%u%s", waited, gAccPatchesDone ? "" : "!");
		accMark(w);
	}
	return nullptr;
}

// ---------------------------------------------------------------------------
// Live-boot heartbeat. NVRAM keys from earlier boots look identical to fresh ones,
// and a forced power-off loses the unified log, so in live mode: mark every key of
// ours as "pending" as soon as NVRAM exists, then publish a heartbeat every 5 s for
// two minutes with uptime, accelerator/framebuffer counts and the SMU hook state.
// The last heartbeat that survives says when the machine stopped and how far it got.
// ---------------------------------------------------------------------------
static bool nvramReady(void)
{
	OSDictionary *m = IOService::serviceMatching("IODTNVRAM");
	if (!m) return false;
	OSIterator *it = IOService::getMatchingServices(m);
	m->release();
	bool ok = false;
	if (it) { ok = it->getNextObject() != nullptr; it->release(); }
	return ok;
}

static unsigned countServices(const char *cls)
{
	OSDictionary *m = IOService::serviceMatching(cls);
	if (!m) return 0;
	OSIterator *it = IOService::getMatchingServices(m);
	m->release();
	unsigned n = 0;
	if (it) { while (it->getNextObject()) n++; it->release(); }
	return n;
}

static uint64_t uptimeSeconds(void)
{
	uint64_t abs = 0, ns = 0;
	clock_get_uptime(&abs);
	absolutetime_to_nanoseconds(abs, &ns);
	return ns / 1000000000ULL;
}


static void rceTlSample(void);   // defined with the IRQ code below; the heartbeat is the only thread
                                // guaranteed to run for the whole 300 s dump window
static void heartbeatThread(void *, wait_result_t)
{
	for (int i = 0; i < 400 && !nvramReady(); i++) IOSleep(50);
	static const char *kStale[] = {
		"renoirlab-smu", "renoirlab-patch", RCE_NVRAM_ATTACH, RCE_NVRAM_ATTACH2,
		"renoirlab-vbios", "renoirlab-vbios2", "renoirlab-hb",
		"renoirlab-fw", "renoirlab-fwdir", "renoirlab-np", "renoirlab-eng",
	};
	for (unsigned i = 0; i < sizeof(kStale) / sizeof(kStale[0]); i++)
		putNvram(kStale[i], "pending");

	syncNvram();
	for (int k = 0; k < 150; k++) {
		IOSleep(2000);
		if ((k & 3) == 0) rceTlSample();   // every 8 s: timeline sample + GPU stall detector
		if (k < 30 && gBar5) tareaInterrupciones(gBar5);
		if (gQuiet) continue;              // no IOLog, no countServices, no putNvram, no syncNvram
		IOLog(RCE_TAG "tick t=%llus last=[%s]\n", (unsigned long long)uptimeSeconds(),
		      gAccLogLen ? gAccLog + (gAccLogLen > 160 ? gAccLogLen - 160 : 0) : "-");
		char hb[200];
		snprintf(hb, sizeof(hb),
		         "t=%llus accel=%u v10=%u fb=%u smu=%d/0x%x/%d psp=%d/st%d/r%d/v%u.%u.%u/e%u gc=%d/%x/%x rs=%d",
		         (unsigned long long)uptimeSeconds(), countServices("IOAccelerator"),
		         countServices("AMDRadeonX5000_AMDVega10GraphicsAccelerator"),
		         countServices("IOFramebuffer"), (int)gSmuHookCalls,
		         (unsigned)gSmuHookVersion, (int)gSmuHookResult,
		         (int)gPspCalls, (int)gPspStage, (int)gPspRet, (unsigned)gPspMajor,
		         (unsigned)gPspMinor, (unsigned)gPspRev, (unsigned)gPspEnum,
		         (int)gGcCalls, (unsigned)gGcRaw, (unsigned)gGcMapped,
		         (int)gSmuResetCalls);
		putNvram("renoirlab-hb", hb);
		if (gFwLogLen) putNvram("renoirlab-fw", gFwLog);
		if (gFwDirDumped) putNvram("renoirlab-fwdir", gFwDir);
		if (gNpLogLen) putNvram("renoirlab-np", gNpLog);
		bool engDirty = gEngLogDirty != 0;
		if (engDirty) { gEngLogDirty = 0; putNvram("renoirlab-eng", gEngLog); }
		if (k < 30 || engDirty) syncNvram();
	}
}

static void startHeartbeat(void)
{
	thread_t th = nullptr;
	if (kernel_thread_start(&heartbeatThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
}

// Panic watchdog (2026-12-08 16:05). A hung boot loses every NVRAM write, but a panic
// report survives and is recovered on the next boot. rcePanicAt=N: at N seconds of uptime
// panic with the whole diagnostic state. Missing report => total lockup or kext not loaded.
extern "C" __attribute__((noreturn)) void rceVmptNullPanic(void *vmm)
{
	unsigned f = 0;
	if (gAccelObj) f = *(const volatile uint16_t *)((const volatile uint8_t *)gAccelObj + 0x1e90);
	panic("renoirlab-vmpt vmm=%p +28=NULL accflags1e90=0x%x | patch: %s | eng: %s | acc: %s",
	      vmm, f, gPatchInfo[0] ? gPatchInfo : "none", gEngLog, gAccLog);
}
static uint32_t gPanicAt;
// SDMA0 register snapshot for the watchdog report (2026-12-08 18:20, gpuRestart 18:13: GFX/KIQ/HIQ
// complete, SDMA0 ring ENABLED with driver WPTR 0x80 but RPTR 0: the engine never fetched).
// SDMA0 base 0x1260 (dwords) = HWLibs table 0x63720d0 (GFX_RB_CNTL 0x12e0, DOORBELL 0x12f2,
// DOORBELL_OFFSET 0x130b). Dump 0x1260..0x129f (engine control/status) and 0x12e0..0x130f
// (GFX queue) from BAR5. Off with -rceNoRegDump.
static bool gNoRegDump;
static char gRegDump[1400];
static void dumpSdmaRegs(void)
{
	if (gNoRegDump) { snprintf(gRegDump, sizeof(gRegDump), "off"); return; }
	IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, findIgpu());
	if (!pci) { snprintf(gRegDump, sizeof(gRegDump), "nopci"); return; }
	IOMemoryMap *map = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress5);
	if (!map) { snprintf(gRegDump, sizeof(gRegDump), "nomap"); return; }
	const volatile uint32_t *r = (const volatile uint32_t *)(uintptr_t)map->getVirtualAddress();
	size_t len = map->getLength(), o = 0;
	static const uint32_t ranges[2][2] = { { 0x1260, 0x12a0 }, { 0x12e0, 0x1310 } };
	for (unsigned k = 0; k < 2; k++) {
		o += snprintf(gRegDump + o, sizeof(gRegDump) - o, "%s%x:", k ? " " : "", ranges[k][0]);
		for (uint32_t i = ranges[k][0]; i < ranges[k][1] && o < sizeof(gRegDump) - 10; i++) {
			if ((size_t)i * 4 + 4 > len) break;
			uint32_t v = r[i];
			o += snprintf(gRegDump + o, sizeof(gRegDump) - o, v ? "%x," : "0,", v);
		}
	}
	map->release();
}
// SDMA0 doorbell experiment (2026-12-08 18:35; panic 18:27 dump: GFX_RB_CNTL 0x40021 enabled,
// RB_BASE ok, RB_WPTR(+0x85)=0x200 (= driver WritePos 0x80 dw), RB_RPTR(+0x83)=0, F32_CNTL(+0x2a)=0
// (not halted), STATUS_REG(+0x25)=0x46dee557 (IDLE, RB_EMPTY), DOORBELL(+0x92)=0x50000000 (enabled).
// Engine idle with work pending -> hypothesis: the doorbell never reaches SDMA (NBIO routing).
// When the ring is stuck >1 s: A) rewrite RB_WPTR by MMIO; B) clear DOORBELL.ENABLE (bit 28) and
// rewrite RB_WPTR. Record RPTR/STATUS after each step in gSdmaExp (panic dump "| exp: ...").
// Off with -rceNoSdmaExp.
static bool gNoSdmaExp;
static char gSdmaExp[2000];
// EFI memory map entries overlapping the GPU carveout (MC_VM_FB_OFFSET 0xa0 -> phys 0xa0000000,
// 512 MB) plus a 16 MB margin: "type:start+pages". Type 0 Reserved, 7 Conventional (= macOS RAM).
static char gMmap[400];
static void dumpCarveoutMap(void)
{
	boot_args *ba = (boot_args *)PE_state.bootArgs;
	if (!ba || !ba->MemoryMap || !ba->MemoryMapDescriptorSize) { snprintf(gMmap, sizeof(gMmap), "noba"); return; }
	IOMemoryDescriptor *md = IOMemoryDescriptor::withAddressRange(ba->MemoryMap, ba->MemoryMapSize,
	                         kIODirectionIn | kIOMemoryMapperNone, nullptr);
	IOMemoryMap *mm = md ? md->map() : nullptr;
	if (!mm) { snprintf(gMmap, sizeof(gMmap), "nomap"); if (md) md->release(); return; }
	const uint8_t *b = (const uint8_t *)(uintptr_t)mm->getVirtualAddress();
	unsigned n = ba->MemoryMapSize / ba->MemoryMapDescriptorSize;
	size_t o = snprintf(gMmap, sizeof(gMmap), "n=%u", n);
	const uint64_t lo = 0x9f000000ULL, hi = 0xc1000000ULL;
	for (unsigned i = 0; i < n && o < sizeof(gMmap) - 40; i++) {
		const EfiMemoryRange *e = (const EfiMemoryRange *)(b + (size_t)i * ba->MemoryMapDescriptorSize);
		uint64_t s0 = e->PhysicalStart, s1 = s0 + e->NumberOfPages * 4096ULL;
		if (s1 > lo && s0 < hi)
			o += snprintf(gMmap + o, sizeof(gMmap) - o, " %u:%llx+%llx", e->Type,
			              (unsigned long long)s0, (unsigned long long)e->NumberOfPages);
	}
	mm->release(); md->release();
}
// IH storm watch (2026-12-09 08:15). Boot 08:05 (agpfix): IH writes now land, but at t=88 s the
// box died with "TLB flush timeout": CPU0 stuck in AMDRadeonX6000Framebuffer's MSI handler (IH ring
// processing 0x1da4c3, reads IH_RB_RPTR 0x1123 / WPTR 0x1124) = interrupt storm; our t=90 dump never
// ran. Sample every 250 ms; keep the last 24 samples; on a storm (WPTR moved > 512 entries in each of
// 3 consecutive samples) dump and panic at once from this thread (other CPUs are still alive).
// IH_RB_CNTL 0x1120 RB_SIZE bits 1..5 = log2(ring dwords); IV entries are 32 bytes.
static char gIhRing[700];
static void dumpIhRing(volatile uint32_t *r)
{
	uint32_t cntl = r[0x1120], w = r[0x1124], rp = r[0x1123];
	uint64_t base = ((uint64_t)(r[0x1122] & 0xff) << 40) | ((uint64_t)r[0x1121] << 8);
	uint32_t size = 4u << ((cntl >> 1) & 0x1f);
	size_t o = snprintf(gIhRing, sizeof(gIhRing), "cntl=%x base=%llx sz=%x r=%x w=%x wa=%x/%x", cntl,
	                    (unsigned long long)base, size, rp, w, r[0x1125], r[0x1126]);
	uint64_t phys = base;
	if (base >= 0xf400000000ULL && base < 0xf420000000ULL) phys = base - 0xf400000000ULL + 0xa0000000ULL;
	else if (base >= 0xf400000000ULL) { snprintf(gIhRing + o, sizeof(gIhRing) - o, " gart"); return; }
	if (!size || size > 0x100000) { snprintf(gIhRing + o, sizeof(gIhRing) - o, " badsz"); return; }
	IOMemoryDescriptor *md = IOMemoryDescriptor::withAddressRange(phys, size, kIODirectionIn | kIOMemoryMapperNone, nullptr);
	IOMemoryMap *mm = md ? md->map() : nullptr;
	if (!mm) { snprintf(gIhRing + o, sizeof(gIhRing) - o, " nomap"); if (md) md->release(); return; }
	const volatile uint32_t *q = (const volatile uint32_t *)(uintptr_t)mm->getVirtualAddress();
	uint32_t n = size / 32, wi = ((w & (size - 1)) & ~31u) / 32;
	// histogram of dw0 (client/src/ring/vmid) over the 128 entries before WPTR
	uint32_t key[8] = {0}, cnt[8] = {0}, other = 0;
	for (uint32_t k = 1; k <= 128 && k <= n; k++) {
		uint32_t e = (wi + n - k) % n, d0 = q[e * 8];
		unsigned j;
		for (j = 0; j < 8 && cnt[j] && key[j] != d0; j++) {}
		if (j < 8) { key[j] = d0; cnt[j]++; } else other++;
	}
	o += snprintf(gIhRing + o, sizeof(gIhRing) - o, " h:");
	for (unsigned j = 0; j < 8 && cnt[j]; j++) o += snprintf(gIhRing + o, sizeof(gIhRing) - o, "%x*%u,", key[j], cnt[j]);
	o += snprintf(gIhRing + o, sizeof(gIhRing) - o, "o%u e:", other);
	for (uint32_t k = 1; k <= 4 && o < sizeof(gIhRing) - 60; k++) {
		uint32_t e = (wi + n - k) % n;
		o += snprintf(gIhRing + o, sizeof(gIhRing) - o, "%x/%x/%x/%x/%x;", q[e * 8], q[e * 8 + 3],
		              q[e * 8 + 4], q[e * 8 + 5], q[e * 8 + 6]);
	}
	mm->release(); md->release();
}
// SDMA stall snapshot (2026-12-09 09:50). Boot 09:36 (vramfix): no VM faults, GFX EOP + SDMA TRAP interrupts
// flow, userland alive to t=69, but gpuRestart at ~55 s: channel VMPT (on SDMA0) stuck INSIDE an IB
// (ring ReadPos 0x2710 right after INDIRECT 80000004 c0060680 000000ff 00000108), no fault, intr delta 5.9 s.
// When SDMA0 RB_RPTR stays != RB_WPTR for 2 s, record once: SDMA status + IB regs (SDMA0 base 0x1260:
// STATUS +0x25, IB_CNTL +0x8a, IB_RPTR +0x8b, IB_OFFSET +0x8c, IB_BASE lo/hi +0x8d/+0x8e, IB_SIZE +0x8f),
// 24 IB dwords before and 8 after IB_RPTR (GART VA translated through VMID0's flat page table: PT base
// 0x1A72b/c, start 0x1A74b <<12), and nonzero MMHUB 0x1A6d0..0x1A72a (VM invalidate engines; X5000
// fillMMHubRegisters uses 0x6d1/0x6e3/0x6f5/0x707/0x708).
static char gStall[1100];
static bool readPhys32(uint64_t pa, uint32_t *out, unsigned n)
{
	IOMemoryDescriptor *md = IOMemoryDescriptor::withAddressRange(pa & ~0xfffULL, 0x2000, kIODirectionIn | kIOMemoryMapperNone, nullptr);
	IOMemoryMap *mm = md ? md->map() : nullptr;
	if (!mm) { if (md) md->release(); return false; }
	const volatile uint32_t *q = (const volatile uint32_t *)(uintptr_t)(mm->getVirtualAddress() + (pa & 0xfff));
	for (unsigned i = 0; i < n; i++) out[i] = q[i];
	mm->release(); md->release();
	return true;
}
static bool gartToPhys(volatile uint32_t *r, uint64_t va, uint64_t *pa)
{
	uint64_t pt = ((uint64_t)r[0x1A72b] | ((uint64_t)r[0x1A72c] << 32)) & 0xfffffffff000ULL;
	uint64_t start = ((uint64_t)r[0x1A74b] | ((uint64_t)(r[0x1A74c] & 0xf) << 32)) << 12;
	if (!pt || va < start) return false;
	uint32_t pte[2];
	if (!readPhys32(pt + ((va - start) >> 12) * 8, pte, 2)) return false;
	uint64_t e = (uint64_t)pte[0] | ((uint64_t)pte[1] << 32);
	if (!(e & 1)) return false;
	uint64_t a = e & 0xfffffffff000ULL;
	if (!(e & 2) && gVramPhys && a < gVramSize) a += gVramPhys;   // local entry given as VRAM offset
	*pa = a | (va & 0xfff);
	return true;
}
static void snapSdmaStall(volatile uint32_t *r)
{
	const uint32_t B = 0x1260;
	uint32_t ibc = r[B + 0x8a], ibr = r[B + 0x8b], ibo = r[B + 0x8c], ibl = r[B + 0x8d], ibh = r[B + 0x8e], ibs = r[B + 0x8f];
	size_t o = snprintf(gStall, sizeof(gStall), "t=%llu rb=%x/%x st=%x ibc=%x ibr=%x ibo=%x ib=%x_%x ibs=%x",
	                    (unsigned long long)uptimeSeconds(), r[B + 0x83], r[B + 0x85], r[B + 0x25], ibc, ibr, ibo, ibh, ibl, ibs);
	uint64_t va = (((uint64_t)ibh << 32) | ibl) + ibr, pa = 0;
	uint64_t from = va >= 96 ? va - 96 : 0;
	if (gartToPhys(r, from, &pa) && ((pa & 0xfff) + 128) <= 0x2000) {
		uint32_t w[32];
		if (readPhys32(pa, w, 32)) {
			// 'X' = the 128 bytes cross a GART page: words after the boundary may belong to another page
			o += snprintf(gStall + o, sizeof(gStall) - o, " pa=%llx%s w:", (unsigned long long)pa,
			              ((from & 0xfff) + 128 > 0x1000) ? "X" : "");
			for (unsigned i = 0; i < 32 && o < sizeof(gStall) - 12; i++)
				o += snprintf(gStall + o, sizeof(gStall) - o, "%s%x,", i == 24 ? ">" : "", w[i]);
		}
	} else o += snprintf(gStall + o, sizeof(gStall) - o, " noxlat");
	// 11:10: NEVER read VM_INVALIDATE_ENG*_SEM (MMHUB 0x6d1-0x6e2, GC 0x891-0x8a2): a read acquires the
	// semaphore (boot 11:02 dump showed all 18 MMHUB SEM = 1 after our read). Only REQ/ACK (+ADDR) of both hubs.
	static const uint32_t rg[][2] = { { 0x1A6e3, 0x1A707 }, { 0x28a3, 0x28c7 } };
	for (unsigned k = 0; k < 2; k++) {
		o += snprintf(gStall + o, sizeof(gStall) - o, k ? " gc:" : " mm:");
		for (uint32_t i = rg[k][0]; i < rg[k][1] && o < sizeof(gStall) - 20; i++) {
			uint32_t v = r[i];
			if (v && v != 0xffffffff) o += snprintf(gStall + o, sizeof(gStall) - o, "%x=%x,", i & 0xfff, v);
		}
	}
}

// Full-boot IV histogram (2026-12-09 10:00). Boot 09:53: no SDMA stall, but checkGPUProgress signalled a
// hardware error after "IOAccelDisplayPipe (fbindex=0) transaction stamp index 35 time out"; display_change
// handlers took 15-59 s. Display transactions complete on display (DCN) interrupts; the last-128 histograms
// only ever showed SDMA0 (0x08) and GRBM_CP (0x14). Count every IV entry the GPU writes, by dw0 low 16 bits
// (client | src<<8), reading the ring (IH_RB_BASE, AGP 1:1) between successive WPTR samples.
static char gIrqHist[500];
static uint32_t gHk[32], gHc[32], gHother, gHlost;

// --- 5-minute timeline + GPU stall detector (2026-12-10 11:40) ------------------------------
// The USB boot is too slow to run anything interactively, so the kernel dumps its own timeline.
// Every 8 s we sample the counters that describe GPU progress and display pacing:
//   sub = submitCommandBuffer calls      eop = CP EOP interrupts (14/b5)
//   fl  = flip interrupts (04/23)        vb  = VBlank interrupts (04/3c)
// A "stall" is >=1 new submit with the CP EOP count frozen for two consecutive samples: that is
// the GPU not retiring work (the gpuRestart reports prove those end in a GPU reset).
#define RCE_TL_N 40
struct RceTlSample { uint16_t t, sub, eop, fl, vb; };
static RceTlSample gTl[RCE_TL_N];
static volatile int gTlN;
static volatile uint32_t gStallN, gStallMs, gStallMaxMs;
static uint32_t gStallStartTs;
static bool gStallActive;
static uint32_t gTlLastSub, gTlLastEop;

static uint32_t rceAtou(const char *p)
{
	uint32_t v = 0;
	while (*p >= '0' && *p <= '9') v = v * 10 + (uint32_t)(*p++ - '0');
	return v;
}

// Parse "cc/ss*<count>," out of gIrqHist (kernel libkern has no strstr/strtoul here).
static uint32_t rceHistCount(const char *key)
{
	size_t kl = 0;
	while (key[kl]) kl++;
	for (const char *p = gIrqHist; *p; p++) {
		size_t i = 0;
		while (i < kl && p[i] && p[i] == key[i]) i++;
		if (i == kl && p[kl] == '*') return rceAtou(p + kl + 1);
	}
	return 0;
}

static void rceTlSample(void)
{
	uint32_t sub = 0, eop = rceHistCount("14/b5");
	uint32_t fl = rceHistCount("04/23"), vb = rceHistCount("04/3c");
	if (sub != gTlLastSub && eop == gTlLastEop) {          // work queued, none retired
		uint32_t now = (uint32_t)uptimeSeconds();
		if (!gStallActive) { gStallActive = true; gStallStartTs = now; }
		else if (now - gStallStartTs >= 8) {
			gStallN++;
			gStallMs += now - gStallStartTs;
			if (now - gStallStartTs > gStallMaxMs) gStallMaxMs = now - gStallStartTs;
			gStallActive = false;                          // count once per stall episode
		}
	}
	else if (eop != gTlLastEop) gStallActive = false;
	gTlLastSub = sub; gTlLastEop = eop;
	if (gTlN >= RCE_TL_N) return;
	RceTlSample &s = gTl[gTlN++];
	s.t = (uint16_t)uptimeSeconds();
	s.sub = (uint16_t)sub; s.eop = (uint16_t)eop;
	s.fl = (uint16_t)fl;   s.vb = (uint16_t)vb;
}

static void rceTlRender(char *out, size_t n)
{
	size_t o = snprintf(out, n, "stall=[n=%u ms=%u max=%u] tl=[", gStallN, gStallMs, gStallMaxMs);
	for (int i = 0; i < gTlN && o < n - 24; i++)
		o += snprintf(out + o, n - o, "%u:%u,%u,%u,%u;", gTl[i].t, gTl[i].sub, gTl[i].eop,
		              gTl[i].fl, gTl[i].vb);
	if (o < n - 2) { out[o++] = ']'; out[o] = 0; }
}
static void ihHistUpdate(volatile uint32_t *r, uint32_t *lastW)
{
	static IOMemoryDescriptor *md; static IOMemoryMap *mm; static uint64_t mbase; static uint32_t msize;
	uint32_t cntl = r[0x1120], size = 4u << ((cntl >> 1) & 0x1f);
	uint64_t base = ((uint64_t)(r[0x1122] & 0xff) << 40) | ((uint64_t)r[0x1121] << 8);
	if (!base || base >= 0xf400000000ULL || size > 0x100000) return;
	if (!mm || base != mbase || size != msize) {
		if (mm) { mm->release(); md->release(); mm = nullptr; md = nullptr; }
		md = IOMemoryDescriptor::withAddressRange(base, size, kIODirectionIn | kIOMemoryMapperNone, nullptr);
		mm = md ? md->map() : nullptr;
		if (!mm) { if (md) { md->release(); md = nullptr; } return; }
		mbase = base; msize = size; *lastW = r[0x1124] & (size - 1) & ~31u;
		return;
	}
	const volatile uint32_t *q = (const volatile uint32_t *)(uintptr_t)mm->getVirtualAddress();
	uint32_t w = r[0x1124] & (size - 1) & ~31u, n = size / 32;
	uint32_t i = *lastW / 32, e = w / 32, cnt = (e + n - i) % n;
	if (cnt > n / 2) gHlost++;
	for (uint32_t k = 0; k < cnt; k++, i = (i + 1) % n) {
		uint32_t key = q[i * 8] & 0xffff;
		unsigned j;
		for (j = 0; j < 32 && gHc[j] && gHk[j] != key; j++) {}
		if (j < 32) { gHk[j] = key; gHc[j]++; } else gHother++;
	}
	*lastW = w;
	size_t o = snprintf(gIrqHist, sizeof(gIrqHist), "lost=%u o=%u ", gHlost, gHother);
	for (unsigned j = 0; j < 32 && gHc[j] && o < sizeof(gIrqHist) - 16; j++)
		o += snprintf(gIrqHist + o, sizeof(gIrqHist) - o, "%02x/%x*%u,", gHk[j] & 0xff, gHk[j] >> 8, gHc[j]);
}

// IV client table of x6kfb (2026-12-09 10:15), from 0x1da3d3: idx = *(u32 *)(*(dev+0x4488) + 0x3d8 + client*0x20);
// 0xffffffff = client not registered (entry dropped); else decoder = *(*(dev+0x98) + idx*0x38 + 0x18).
// Print "client:idx[!]" for registered clients ('!' = no decoder function).
static char gIhClients[240];
static void dumpIhClients(void)
{
	uint8_t *dev = (uint8_t *)gIhDev;
	if (!dev) { snprintf(gIhClients, sizeof(gIhClients), "nodev"); return; }
	uint8_t *ih = *(uint8_t **)(dev + 0x4488);
	uint8_t *dec = *(uint8_t **)(dev + 0x98) ? **(uint8_t ***)(dev + 0x98) : nullptr;
	if (!ih) { snprintf(gIhClients, sizeof(gIhClients), "noih"); return; }
	size_t o = 0;
	for (unsigned c = 0; c < 32 && o < sizeof(gIhClients) - 12; c++) {
		uint32_t idx = *(uint32_t *)(ih + 0x3d8 + c * 0x20);
		if (idx == 0xffffffff) continue;
		if (idx > 256) { o += snprintf(gIhClients + o, sizeof(gIhClients) - o, "%02x:?%x,", c, idx); continue; }
		bool fn = dec && *(uint64_t *)(dec + (uint64_t)idx * 0x38 + 0x18);
		o += snprintf(gIhClients + o, sizeof(gIhClients) - o, "%02x:%x%s,", c, idx, fn ? "" : "!");
	}
	if (!o) snprintf(gIhClients, sizeof(gIhClients), "none");
}
// Display interrupt state (2026-12-09 10:50, MAP.md §2/§6). Boot 10:27: WindowServer drew the wallpaper but every
// display transaction stayed pending (no IH client 0x04 entries) although client 0x04 is registered.
// Register offsets from amdgpu dcn_2_1_0_offset.h (identical in dcn_2_0_0), all BASE_IDX 2 = DCN/DMU seg2 0x34C0:
//   OTGn_OTG_GLOBAL_SYNC_STATUS 0x1b8a+0x80n (VSTARTUP_INT_EN b0, EVENT_OCCURRED b2, VUPDATE_NO_LOCK_INT_EN b12,
//   OCCURRED b14), OTGn_OTG_VERTICAL_INTERRUPT0_CONTROL 0x1b63+0x80n, HUBPREQn_DCSURF_SURFACE_FLIP_INTERRUPT
//   0x620+0xdc n, OTGn_INTERRUPT_DEST 0x154+n (V_UPDATE b2, VERTICAL_INTERRUPT0 b9, VSTARTUP b16,
//   V_UPDATE_NO_LOCK b19), DCHUB_INTERRUPT_DEST 0x14d / DEST2 0x14f, DMCUB_INTERRUPT_ENABLE 0x326f, STATUS 0x3271,
//   DMCUB_CNTL 0x32a0. DMCUB firmware is not loaded (renoirlab-fw atidmcub_0.dat:none), so any interrupt routed to
//   the DMCUB (DEST bit = 1) is lost: clear those OTG DEST bits (route to host/IH). Off with -rceNoDcnDest.
static bool gNoDcnDest;
// 11:00 experiment (-rceDcnIntEn, default OFF): boot 10:51 showed OTG0 OTG_GLOBAL_SYNC_STATUS = 0x104104 at t=18:
// VSTARTUP/VUPDATE_NO_LOCK events occur (b2/b14) but INT_EN b0/b12 are 0 -> Apple never enabled display IRQs.
// When set: on OTGs with events occurring, set VSTARTUP_INT_EN | VUPDATE_NO_LOCK_INT_EN (amdgpu irq_service_dcn21
// enable fields). Counter "ie=".
static bool gDcnIntEn;
static unsigned gDcnIeSet;
static char gDcn[640];
static unsigned gDcnFixed;
static void dcnIrqSnapshot(volatile uint32_t *r)
{
	const uint32_t B = 0x34C0;
	const uint32_t destMask = (1u << 2) | (1u << 9) | (1u << 16) | (1u << 19);
	size_t o = snprintf(gDcn, sizeof(gDcn), "fx=%u ie=%u ", gDcnFixed, gDcnIeSet);
	for (uint32_t n = 0; n < 4; n++) {
		uint32_t gs = r[B + 0x1b8a + 0x80 * n], vi = r[B + 0x1b63 + 0x80 * n];
		uint32_t fl = r[B + 0x620 + 0xdc * n], de = r[B + 0x154 + n];
		o += snprintf(gDcn + o, sizeof(gDcn) - o, "o%u:%x/%x/%x/%x ", n, gs, vi, fl, de);
		if (!gNoDcnDest && (de & destMask)) { r[B + 0x154 + n] = de & ~destMask; gDcnFixed++; }
		if (gDcnIntEn && (gs & ((1u << 2) | (1u << 14))) && (gs & 0x1001u) != 0x1001u) {
			r[B + 0x1b8a + 0x80 * n] = (gs | 0x1001u) & ~((1u << 4) | (1u << 16));   // never write EVENT_CLEAR bits here
			gDcnIeSet++;
		}
	}
	snprintf(gDcn + o, sizeof(gDcn) - o, "hd=%x/%x dm=%x/%x/%x", r[B + 0x14d], r[B + 0x14f],
	         r[B + 0x326f], r[B + 0x3271], r[B + 0x32a0]);
}

static void dumpAndPanic(const char *why);
// 08:55 timeline probe. Boot 08:45: real IV entry in the IH ring (client 0x08 SDMA0, src 0xf3 CTXEMPTY),
// IH_STATUS BIF_INTERRUPT_LINE=1 from t~12, but RPTR stayed 0 to t=36: Apple's handler never ran.
// Apple's setRptr (x6kfb 0x1e20a4) writes MMIO 0x1123 when dev+0x79 bit4 is set (0x1127=0 in the
// dump -> that path), so a single handler run would move RPTR. Userland also froze (stream log empty)
// as in every boot with SDMA powered. Track to rcePanicAt=70: series every 2.5 s
// "t10:rptr/wptr/IH_STATUS&0xffff/nproc", first RPTR change, MSI control word (PCI cap 0x05, +2)
// at start/end, number of live processes and the newest process names (userland progress).
static char gTimeline[300];
static unsigned countProcs(char *names, size_t nsz)
{
	unsigned n = 0, shown = 0;
	size_t o = 0;
	if (names && nsz) names[0] = 0;
	for (int pid = 1000; pid >= 1; pid--) {
		proc_t pr = proc_find(pid);
		if (!pr) continue;
		n++;
		if (names && shown < 6 && o < nsz - 24) {
			char nm[20] = {0};
			proc_name(pid, nm, sizeof(nm));
			o += snprintf(names + o, nsz - o, "%d:%s,", pid, nm);
			shown++;
		}
		proc_rele(pr);
	}
	return n;
}
static uint16_t msiCtl(IOPCIDevice *pci)
{
	uint8_t off = 0;
	if (!pci || !pci->findPCICapability(kIOPCIMSICapability, &off) || !off) return 0xdead;
	return pci->configRead16(off + 2);
}
static void sdmaSeries(volatile uint32_t *r)
{
	IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, findIgpu());
	uint16_t msi0 = msiCtl(pci);
	struct S { uint32_t t10, rp, wp, st, np, gs, fl; } sm[28];
	unsigned ns = 0, hot = 0, rpChanges = 0, gpHot = 0;
	uint32_t prevGp = gIhGp, prevR2 = r[0x1123];
	uint32_t sdPrev = r[0x12e3], sdSame = 0; bool sdSnapped = false;
	uint32_t histW = 0;
	// 10:20 SDMA re-power (boot 10:03: after each Apple GPU reset SDMA0 never ran again, ReadPos 0 /
	// WritePos 0x600; SDMA is power-gated by default on the APU and we only sent PowerUpSdma once).
	// If RB_RPTR is frozen >= 1 s with work pending, resend PowerUpSdma (SMU msg 0xE), at most every 3 s,
	// and record whether RPTR moved afterwards. Off with -rceNoSdmaRepwr.
	unsigned pwN = 0, pwMoved = 0; uint32_t pwResp = 0, pwRptr = 0, pwT10 = 0; bool pwPending = false;
	bool noRepwr = bootArg("-rceNoSdmaRepwr");
	char nv[720];
	uint32_t prevW = r[0x1124], prevR = r[0x1123], firstR = 0;
	uint64_t nextSample = 0;
	// 10:15: watch mode (-rceWatch, no rcePanicAt): run 300 s, log a summary line every 5 s instead of panicking
	unsigned logTick = 0;
	while (uptimeSeconds() + 2 < (gPanicAt ? gPanicAt : 300)) {
		IOSleep(250);
		ihHistUpdate(r, &histW);
		if (++logTick % 20 == 0) {
			dumpIhClients();
			uint8_t *hm = (uint8_t *)gHwMem;
			snprintf(nv, sizeof(nv), "t=%llu sd=%x/%x st=%x gp=%u sr=%u vf=u%u/i%u np=%u pw=%u/%x/%u rst=%u/%u/%x/%x "
			         "hm=%llx/%llx/%llx/%llx cl=%s irq=%s",
			         (unsigned long long)uptimeSeconds(), r[0x12e3], r[0x12e5], r[0x1285], gIhGp, gIhSr, gVfUpd,
			         gVfInv, countProcs(nullptr, 0), pwN, pwResp, pwMoved, gSdRst, gSdRstSmu, gSdRstPre, gSdRstPost,
			         hm ? *(unsigned long long *)(hm + 0x40) : 0ULL, hm ? *(unsigned long long *)(hm + 0x48) : 0ULL,
			         hm ? *(unsigned long long *)(hm + 0x50) : 0ULL, hm ? *(unsigned long long *)(hm + 0xa0) : 0ULL,
			         gIhClients, gIrqHist);
			putNvram("renoirlab-watch", nv);
			dcnIrqSnapshot(r);
			putNvram("renoirlab-dcn", gDcn);
			// 11:00: no syncNvram here: boots 10:27/10:51 stopped updating after t=18 (probe thread likely
			// blocked in IODTNVRAM::sync); data now leaves through the rcePanicAt dump.
		}
		if (!gPanicAt && logTick % 20 == 0) {
			IOLog(RCE_TAG "watch t=%llu sd=%x/%x gp=%u sr=%u vf=u%u/i%u rpch=%u np=%u st=%x clients=%s irq=%s\n",
			      (unsigned long long)uptimeSeconds(), r[0x12e3], r[0x12e5], gIhGp, gIhSr, gVfUpd, gVfInv,
			      rpChanges, countProcs(nullptr, 0), r[0x1162], gIhClients, gIrqHist);
			if (gStall[0]) { IOLog(RCE_TAG "watch stall %s\n", gStall); gStall[0] = 0; }
		}
		uint32_t cntl = r[0x1120], w = r[0x1124], rp = r[0x1123];
		uint32_t size = 4u << ((cntl >> 1) & 0x1f);
		uint32_t ent = size ? (((w & ~31u) - (prevW & ~31u)) & (size - 1)) / 32 : 0;
		prevW = w;
		uint32_t t10 = (uint32_t)(mach_absolute_time() / 100000000ULL);
		if (rp != prevR) { if (!rpChanges++) firstR = t10; prevR = rp; }
		uint32_t gp = gIhGp;
		// 09:20: fire only on a stuck handler (RPTR frozen with entries pending) or an extreme rate;
		// boot 09:15 fired at 2000/250 ms while Apple was keeping up (RPTR == WPTR).
		bool stuck = (rp == prevR2) && (w != rp);
		prevR2 = rp;
		hot = (ent > 512 && stuck) ? hot + 1 : 0;   // 09:40: flood with Apple keeping up is not a hang
		gpHot = ((gp - prevGp) > 2000 && stuck) || (gp - prevGp) > 40000 ? gpHot + 1 : 0;
		prevGp = gp;
		{
			uint32_t sr = r[0x12e3], sw = r[0x12e5];
			sdSame = (sr == sdPrev && sr != sw) ? sdSame + 1 : 0;
			sdPrev = sr;
			if (pwPending && sr != pwRptr) { pwMoved++; pwPending = false; }
			if (!gNoSdmaPwr && !noRepwr && sdSame >= 4 && t10 >= pwT10 + 30) {
				uint32_t pre = 0;
				pwResp = smuSendMsg(r, 0xE, 0, &pre);
				pwN++; pwT10 = t10; pwRptr = sr; pwPending = true;
			}
			if (sdSame >= 8 && !sdSnapped) {
				sdSnapped = true; snapSdmaStall(r);   // 8 x 250 ms
				putNvram("renoirlab-stall", gStall); syncNvram();
			}
			if (!gPanicAt && sdSame == 0 && sdSnapped && !gStall[0]) sdSnapped = false;  // watch: re-arm after logging
		}
		if (t10 >= nextSample && ns < 28) {
			nextSample = t10 + 25;
			sm[ns++] = { t10, rp, w, r[0x1162] & 0xffff, countProcs(nullptr, 0), r[0x34C0 + 0x1b8a], r[0x34C0 + 0x620] };
		}
		size_t o = snprintf(gSdmaExp, sizeof(gSdmaExp), "gcpoll=%u/%u vmppoll=%u/%u gfxinv=%u/%u/%u gcf=%x/%x mmf=%x/%x sd=%x/%x rpch=%u@%u gp=%u@%u sr=%u@%u last=%x ring=%x/%x wboff=%u vf=u%u/i%u/p%u/d%u/x%u/e%u ser:",
		                    gGcPollFixed, gGcPollSeen, gVmpPollSee, gVmpPollFix, gGfxInvOk, gGfxInvFail, gGfxInvSkip,
		                    r[0x284b], r[0x284c], r[0x1A68b], r[0x1A68c],
		                    r[0x12e3], r[0x12e5], rpChanges, firstR, gIhGp, gIhGpFirst, gIhSr, gIhSrFirst, gIhSrLast,
		                    gIhRp3c, gIhWp44, gIhWbOff, gVfUpd, gVfInv, gVfPte, gVfPde, gVfDec, gVfEarly);
		for (unsigned i = 0; i < ns && o < sizeof(gSdmaExp) - 40; i++)
			o += snprintf(gSdmaExp + o, sizeof(gSdmaExp) - o, "%u:%x/%x/%x/p%u/g%x/f%x,", sm[i].t10, sm[i].rp, sm[i].wp,
			              sm[i].st, sm[i].np, sm[i].gs, sm[i].fl);
		if (hot >= 3) { dumpIhRing(r); dumpAndPanic("ihstorm"); }
		if (gpHot >= 2) {
			char names[200];
			unsigned np = countProcs(names, sizeof(names));
			snprintf(gTimeline, sizeof(gTimeline), "msi=%x/%x nproc=%u new=%s", msi0, msiCtl(pci), np, names);
			dumpIhRing(r);
			dumpAndPanic("gpstorm");
		}
	}
	char names[200];
	unsigned np = countProcs(names, sizeof(names));
	snprintf(gTimeline, sizeof(gTimeline), "msi=%x/%x nproc=%u new=%s", msi0, msiCtl(pci), np, names);
	dumpIhRing(r);
}
static void sdmaExpThread(void *, wait_result_t)
{
	dumpCarveoutMap();
	if (gNoSdmaExp) { snprintf(gSdmaExp, sizeof(gSdmaExp), "off"); return; }
	while (uptimeSeconds() < 8) IOSleep(500);
	IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, findIgpu());
	if (!pci) { snprintf(gSdmaExp, sizeof(gSdmaExp), "nopci"); return; }
	IOMemoryMap *map = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress5);
	if (!map || map->getLength() < 0x1310 * 4) { snprintf(gSdmaExp, sizeof(gSdmaExp), "nomap"); return; }
	volatile uint32_t *r = (volatile uint32_t *)(uintptr_t)map->getVirtualAddress();
	const uint32_t CNTL = 0x12e0, RPTR = 0x12e3, WPTR = 0x12e5, DB = 0x12f2, ST = 0x1285;
	snprintf(gSdmaExp, sizeof(gSdmaExp), "armed");
	if (!gNoSdmaPwr) { sdmaSeries(r); map->release(); return; }
	unsigned stuck = 0;
	while (uptimeSeconds() + 6 < (gPanicAt ? gPanicAt : 120)) {
		uint32_t c = r[CNTL], rp = r[RPTR], wp = r[WPTR];
		if ((c & 1) && wp != rp) stuck++; else stuck = 0;
		if (stuck >= 5) {
			size_t o = snprintf(gSdmaExp, sizeof(gSdmaExp), "t=%llu c=%x r=%x w=%x db=%x st=%x",
			                    (unsigned long long)uptimeSeconds(), c, rp, wp, r[DB], r[ST]);
			r[WPTR] = wp;
			IOSleep(500);
			o += snprintf(gSdmaExp + o, sizeof(gSdmaExp) - o, " A:r=%x st=%x", r[RPTR], r[ST]);
			if (r[RPTR] == rp) {
				uint32_t db = r[DB];
				r[DB] = db & ~(1U << 28);
				r[WPTR] = wp;
				IOSleep(500);
				o += snprintf(gSdmaExp + o, sizeof(gSdmaExp) - o, " B:db=%x r=%x st=%x", r[DB], r[RPTR], r[ST]);
				IOSleep(1500);
				snprintf(gSdmaExp + o, sizeof(gSdmaExp) - o, " B2:r=%x", r[RPTR]);
			}
			break;
		}
		IOSleep(200);
	}
	map->release();
}
// AGP aperture for the APU (2026-12-09 08:00). Boot 07:52: once SDMA ran, MMHUB logged a write fault
// CID 0x1a = OSS (IH, gmc_v9_0.c mmhub_client_ids_renoir) VMID0 at 0x26d25000 = raw system-physical
// address. Apple's dGPU path leaves AGP off (AGP_BOT 0xffffff > AGP_TOP 0) so VMID0 addresses outside
// FB/GART fault -> no interrupts -> userland freeze. amdgpu (mmhub_v1_0_init_system_aperture_regs)
// programs AGP_BASE 0, AGP_BOT/TOP = agp_start/end >> 24, SYSTEM_APERTURE_LOW = min(fb, agp) >> 18.
// Here: AGP = [0, 0xf3ffffffff] (just below FB 0xf400000000) -> system physical 1:1, both hubs.
// MMHUB 0x1A82e TOP / 0x82f BOT / 0x830 BASE / 0x831 SYS_LOW; GFXHUB 0x2982/0x2983/0x2984/0x2985
// (same layout, matched by value against FB_LOCATION 0x2980/1). A thread re-applies it every 20 ms
// until t=75 s in case Apple's GMC init rewrites it. Off with -rceNoAgp.
// 08:20 NARROWED. Boot 08:05 and 08:13 with AGP=[0,0xf3ff..]: both died with TLB flush timeout, CPU0
// stalled ON the MMIO read of IH_RB_RPTR and CPU10 on an XHCI register read -> SoC fabric hang, not an
// IRQ storm (the storm detector never fired). Suspect: the 1:1 window also covers MMIO holes, so stray
// VMID0 writes that used to fault harmlessly now land anywhere. Now the window covers only the 16 MB
// granules holding the IH ring (IH_RB_BASE 0x1121/0x1122, addr>>8 / >>40) and its WPTR writeback
// (IH_RB_WPTR_ADDR_LO/HI 0x1126/0x1125), once Apple has programmed them; SYS_APERTURE_LOW = AGP_BOT<<6.
static bool gNoAgp;
// v53: aviso "el sistema va a dormir" (IOPMrootDomain via registerInterest, ya importado por kpi.iokit):
// pone gSleeping para que la rafaga post-despertar deje de tocar MMIO antes de suspender.
static IOReturn wakeSleepCb(void *, void *, UInt32 type, IOService *, void *, vm_size_t)
{
	if (type == kIOMessageSystemWillSleep && gReposoProbe) __atomic_store_n(&gRepWillTicks, mach_absolute_time(), __ATOMIC_RELAXED);
	if (type == kIOMessageSystemWillSleep) gSleeping = 1;
	return kIOReturnSuccess;
}
static uint32_t gBootTag;   // identificador de arranque: las claves wake* de sesiones previas se distinguen por b=
// v55: IODTNVRAM::syncInternal limita a un sync cada 900 s y `det` lo consume; el canal fiable tras
// despertar es el IORegistry (propiedades RenoirWake* en el nodo de la GPU, leidas por tools/wake-capture.sh).
// SOLO se llama desde el hilo agpFixThread/wakeWatch (aloca).
static void wakeReg(const char *key, const char *val)
{
	IOService *g = findIgpu();
	if (!g) return;
	OSString *s = OSString::withCString(val);
	if (s) { g->setProperty(key, s); s->release(); }
}
// Sync inmediato de una variable (salta el limite de 900 s), como hace `nvram` con SYNCNOW.
static void nvramForceSync(const char *name)
{
	if (gNoNvram) return;
	OSDictionary *m = IOService::serviceMatching("IODTNVRAM");
	if (!m) return;
	OSIterator *it = IOService::getMatchingServices(m);
	m->release();
	if (!it) return;
	IOService *nvr = OSDynamicCast(IOService, it->getNextObject());
	if (nvr) {
		OSString *s = OSString::withCString(name);
		if (s) { nvr->setProperty("IONVRAM-FORCESYNCNOW-PROPERTY", s); s->release(); }
	}
	it->release();
}
// Foto de registros (SOLO lectura): rangos de dwords inclusivos; fuera del mapa BAR5 se anota 0xbad0bad0.
#define SNAP_N 265
static constexpr uint32_t kSnapRg[][2] = {
	{ 0x1120, 0x112a }, { 0x1160, 0x1190 }, { 0x1260, 0x12f0 }, { 0x1A680, 0x1A690 },
	{ 0x1A82c, 0x1A834 }, { 0x2980, 0x2986 }, { 0xE10, 0xE13 }, { 0x3068, 0x306e },
	// v56: OTG0-3 GLOBAL_SYNC_STATUS (0x34C0+0x1b8a+0x80n) y OTG0-3 INTERRUPT_DEST (0x34C0+0x154+n)
	{ 0x504A, 0x504A }, { 0x50CA, 0x50CA }, { 0x514A, 0x514A }, { 0x51CA, 0x51CA }, { 0x3614, 0x3617 },
	// v59: CP_ME1/ME2_PIPE0-3_INT_CNTL (EOP de computo en la tabla IRQ de Apple: reg 0x3085..0x308c, mask=value=0x04000000)
	{ 0x3085, 0x308c },
};
static constexpr unsigned snapCountRg(unsigned k = 0)
{
	return k >= sizeof(kSnapRg) / sizeof(kSnapRg[0]) ? 0 : (kSnapRg[k][1] - kSnapRg[k][0] + 1) + snapCountRg(k + 1);
}
static_assert(snapCountRg() == SNAP_N, "SNAP_N debe ser el total exacto de dwords de kSnapRg");
static uint32_t gSnapGood[SNAP_N], gSnapNow[SNAP_N], gPciGood[64], gPciNow[64];
static char gWakeDiff[3300], gWakePciDiff[1300], gWakeIhS[1300];
static bool gSnapGoodOk;
static uint32_t gGoodIh[3], gGoodMsi[4], gGoodGp, gGoodSr;
static uint8_t gMsiOff;
static IOPCIDevice *gWakePci;
static volatile uint32_t gIhKick, gIhKickOk, gMsiFix, gIhKickRp, gIhKickWp;
static bool gNoIhKick;                      // -rceNoIhKick
static void snapRegs(volatile uint32_t *r, uint32_t *buf)
{
	unsigned n = 0;
	bool gcOk = gcReadable(r);                  // v58: sin GFXOFF confirmado no se leen registros GC
	for (unsigned k = 0; k < sizeof(kSnapRg) / sizeof(kSnapRg[0]); k++)
		for (uint32_t a = kSnapRg[k][0]; a <= kSnapRg[k][1] && n < SNAP_N; a++)
			buf[n++] = (a < gBar5Len) ? ((isGcAddr(a) && !gcOk) ? 0xbadf0ff0u : r[a]) : 0xbad0bad0;
}
static void snapPci(IOPCIDevice *pci, uint32_t *buf)
{
	for (unsigned i = 0; i < 64; i++) buf[i] = pci->configRead32(i * 4);
}
static void readMsi(IOPCIDevice *pci, uint32_t *o)
{
	o[0] = pci->configRead16(gMsiOff + 2);
	o[1] = pci->configRead32(gMsiOff + 4);
	if (o[0] & 0x80) { o[2] = pci->configRead32(gMsiOff + 8); o[3] = pci->configRead16(gMsiOff + 12); }
	else { o[2] = 0; o[3] = pci->configRead16(gMsiOff + 8); }
}
// Diferencias addr:bueno>ahora; trunca a ~3000 caracteres indicando cuantas faltan.
// Diferencias addr:a>b; trunca a lim caracteres indicando cuantas faltan. excl: omite punteros que
// siempre cambian (RPTR/WPTR de IH 0x1123/4 y de SDMA0 0x12e3-0x12e6).
static void snapDiff2(char *out, size_t sz, size_t lim, const uint32_t *ga, const uint32_t *gb, bool excl)
{
	size_t o = 0; unsigned n = 0, skipped = 0;
	out[0] = 0;
	for (unsigned k = 0; k < sizeof(kSnapRg) / sizeof(kSnapRg[0]); k++)
		for (uint32_t a = kSnapRg[k][0]; a <= kSnapRg[k][1] && n < SNAP_N; a++, n++) {
			if (ga[n] == gb[n]) continue;
			if (excl && (a == 0x1123 || a == 0x1124 || (a >= 0x12e3 && a <= 0x12e6))) continue;
			if (o + 30 > lim || o + 30 > sz) { skipped++; continue; }
			o += (size_t)snprintf(out + o, sz - o, "%x:%x>%x;", a, ga[n], gb[n]);
		}
	if (skipped) snprintf(out + o, sz - o, "...+%u", skipped);
	if (!out[0]) snprintf(out, sz, "sin-cambios");
}
static void snapDiff(char *out, size_t sz) { snapDiff2(out, sz, 3000, gSnapGood, gSnapNow, false); }
static void pciDiff(char *out, size_t sz)
{
	size_t o = 0; unsigned skipped = 0;
	out[0] = 0;
	for (unsigned i = 0; i < 64; i++) {
		if (gPciGood[i] == gPciNow[i]) continue;
		if (o + 30 > sz) { skipped++; continue; }
		o += (size_t)snprintf(out + o, sz - o, "%x:%x>%x;", i * 4, gPciGood[i], gPciNow[i]);
	}
	if (skipped) snprintf(out + o, sz - o, "...+%u", skipped);
	if (!out[0]) snprintf(out, sz, "sin-cambios");
}
static bool gIrqRearm;                      // -rceIrqRearm (opt-in desde v57)
struct IhHist { uint32_t key[32], cnt[32], other, n; };
static IhHist gHgood, gHpost, gHnew, gHcpGood, gHcpNow;
// v59: registros CP_INT_CNTL (GFX 0x306a-c y ME1/ME2 pipe0-3 0x3085-c); bits de enable de la tabla de Apple
static const uint32_t kCpRegs[11] = { 0x306a, 0x306b, 0x306c, 0x3085, 0x3086, 0x3087, 0x3088, 0x3089, 0x308a, 0x308b, 0x308c };
#define CP_ENABLE_MASK 0x0DC05000u
static uint32_t gCpGood[11], gCpGoodMask;
static bool gNoCpInt;                       // -rceNoCpInt
static volatile uint32_t gRearmN, gRearmGpBefore, gRearmGpAfter;
static volatile int gRearmStarted;
static uint32_t gRearmH[32], gRearmR0[32], gRearmR1[32];
// Histograma de IV (client = dword0 bits 0-7, src = bits 8-15; entrada de 32 bytes) leyendo el anillo
// por mapa propio (como ihHistUpdate). good: ultimas 512 antes de WPTR; si no: entradas 0..WPTR (max 256).
// SOLO desde el hilo.
static bool ihRingHist(volatile uint32_t *r, bool good, IhHist *h)
{
	memset(h, 0, sizeof(*h));
	if (__sync_lock_test_and_set(&gIhMapBusy, 1)) return false;   // v57: mapa compartido con el cursor
	uint32_t n = 0, w = 0, cnt, start;
	const volatile uint32_t *q = ihRingMap(r, &n, &w);
	if (!q) { __sync_lock_release(&gIhMapBusy); return false; }
	if (good) { cnt = n < 512 ? n : 512; start = (w + n - cnt) % n; }
	else { cnt = w < 256 ? w : 256; start = 0; }
	h->n = cnt;
	for (uint32_t k = 0, i = start; k < cnt; k++, i = (i + 1) % n) {
		uint32_t d = q[i * 8];
		uint32_t key = (d & 0xffff) | (((d & 0xff) == 0x14) ? (d & 0xff0000) : 0);   // v59: client 0x14 con ring_id
		unsigned j;
		for (j = 0; j < 32 && h->cnt[j] && h->key[j] != key; j++) {}
		if (j < 32) { h->key[j] = key; h->cnt[j]++; } else h->other++;
	}
	__sync_lock_release(&gIhMapBusy);
	return true;
}
static void histStr(char *b, size_t sz, size_t *o, const char *tag, const IhHist *h)
{
	*o += (size_t)snprintf(b + *o, sz - *o, "%s[n=%u o=%u]", tag, h->n, h->other);
	for (unsigned j = 0; j < 32 && h->cnt[j] && *o + 24 < sz; j++) {
		if ((h->key[j] & 0xff) == 0x14)   // 14.<src>.r<ring_id> (me=(id>>2)&3, pipe=id&3, queue=(id>>4)&7)
			*o += (size_t)snprintf(b + *o, sz - *o, "%02x.%x.r%x*%u,", h->key[j] & 0xff, (h->key[j] >> 8) & 0xff,
			                       (h->key[j] >> 16) & 0xff, h->cnt[j]);
		else
			*o += (size_t)snprintf(b + *o, sz - *o, "%02x.%x*%u,", h->key[j] & 0xff, h->key[j] >> 8, h->cnt[j]);
	}
}
// v59: histograma de client 0x14 sobre TODO el anillo: 0..n si ya dio la vuelta (hay entradas no nulas desde
// WPTR hasta el final) o 0..WPTR si no. Mapa compartido con try-lock; solo desde el hilo.
static bool ihRingCp(volatile uint32_t *r, IhHist *h)
{
	memset(h, 0, sizeof(*h));
	if (__sync_lock_test_and_set(&gIhMapBusy, 1)) return false;
	uint32_t n = 0, w = 0;
	const volatile uint32_t *q = ihRingMap(r, &n, &w);
	if (!q) { __sync_lock_release(&gIhMapBusy); return false; }
	bool wrapped = false;
	for (uint32_t i = w; i < n && !wrapped; i++) if (q[i * 8]) wrapped = true;
	uint32_t cnt = wrapped ? n : w;
	h->n = cnt;
	for (uint32_t i = 0; i < cnt; i++) {
		uint32_t d = q[i * 8];
		if ((d & 0xff) != 0x14) continue;
		uint32_t key = (d & 0xffff) | (d & 0xff0000);
		unsigned j;
		for (j = 0; j < 32 && h->cnt[j] && h->key[j] != key; j++) {}
		if (j < 32) { h->key[j] = key; h->cnt[j]++; } else h->other++;
	}
	__sync_lock_release(&gIhMapBusy);
	return true;
}
// NVRAM con sync forzado; valor acotado a 1800 caracteres (marca de truncado).
static void wakeNv(const char *key, char *b, size_t cap)
{
	if (strlen(b) > 1800) { b[1797] = '.'; b[1798] = '.'; b[1799] = '+'; b[1800] = 0; }
	(void)cap;
	putNvramRaw(key, b);
	nvramForceSync(key);
}
// ---------------------------------------------------------------------------
// Ficha 0020 (b): sonda P1 de pantalla (-rcePantalla). SOLO LECTURA.
// Lee unicamente gBar5[0x34C0+offset] de los registros DCN de la ficha 0020 §2,
// incluidos DCN_VM_FB_LOCATION_BASE/TOP, DCN_VM_FB_OFFSET y DCN_VM_AGP_BOT/TOP/BASE
// (BAR5 0x3953..0x3958). Nunca escribe MMIO ni llama a dcnIrqSnapshot.
// Snapshots estaticos A/B1/B2/C/D con t= y trigger; C se captura en el hook
// existente rceTxnHb (solo copia estatica: sin allocs, locks ni NVRAM). La
// publicacion se engancha a la rama sin panic de dumpStatePanic (pieza (a)).
// Ficha 0022 (p1): en los mismos snapshots se leen en paralelo los 52 dwords de
// los 4 pipes HUBP0-3/DPP0-3/OTG0-3 (kPant4Off) por gBar5[0x34C0+off], solo lectura;
// se publican en renoirlab-pant4 sin tocar renoirlab-pant ni renoirlab-pant2.
// ---------------------------------------------------------------------------
static void pantTxnHook(void);
#define PANT_BASE 0x34C0u
#define PANT_KEYN 10u                   // subconjunto clave (ficha 0020 §3), primeros 10
#define PANT_NREG 61u
#define PANT4_NREG 52u                  // 4 pipes x 13 campos (ficha 0022 §3.2)
#define PANT4_MAX 0x1cdcu               // OTG3_OTG_MASTER_EN (offset maximo)
#define PANT_A 0
#define PANT_B1 1
#define PANT_B2 2
#define PANT_C 3
#define PANT_D 4
// Offsets DCN (dcn_2_1_0_offset.h, BASE_IDX 2); indice BAR5 = 0x34C0+offset.
// Primeros 10: subconjunto de deteccion de cambios (DCHUBP_CNTL, PRIMARY_SURFACE_ADDRESS,
// SURFACE_CONFIG, OTG_CONTROL, OTG_BLANK_CONTROL, DPP_CONTROL, CNVC_SURFACE_PIXEL_FORMAT,
// VMID_SETTINGS_0, CURSOR_CONTROL, DCN_VM_FB_LOCATION_BASE).
static const uint16_t kPantOff[PANT_NREG] = {
	0x05f3, 0x060a, 0x05e5, 0x1b41, 0x1b42, 0x0cc5, 0x0ccf, 0x0609, 0x0678, 0x0493,
	0x0494, 0x0495, 0x0496, 0x0497, 0x0498,
	0x0621, 0x0622, 0x0625, 0x060b, 0x0607, 0x061a, 0x061b, 0x061c, 0x0620,
	0x05e6, 0x05e7, 0x05e9, 0x05ea, 0x0637, 0x0638, 0x0645,
	0x0559, 0x055a, 0x055b, 0x0560, 0x0561, 0x0562,
	0x1b5c, 0x1b60, 0x1b5e, 0x1b49, 0x1b4c, 0x1b8a, 0x1b63, 0x0154,
	0x1b2a, 0x1b2f, 0x1b2b, 0x1b36, 0x1b5b,
	0x0cc6, 0x0cd0, 0x0cee, 0x0cfc,
	0x0679, 0x067a, 0x067b, 0x067c, 0x067d, 0x067f, 0x0ce0,
};
// Offsets DCN 2.1 de los 4 pipes (ficha 0022 §3.2; dcn_2_1_0_offset.h, BASE_IDX 2).
// Por pipe i=0..3 (13 campos, en este orden): HUBPi_DCHUBP_CNTL (con HUBP_VTG_SEL
// bits4..7), HUBPREQi_DCSURF_PRIMARY_SURFACE_ADDRESS, _HIGH, HUBPi_DCSURF_PRI_
// VIEWPORT_DIMENSION, HUBPREQi_DCSURF_SURFACE_PITCH, HUBPi_DCSURF_SURFACE_CONFIG,
// DPP_TOP_i_DPP_CONTROL, DPP_TOP_i_DPP_SOFT_RESET, OTGi_OTG_CONTROL,
// OTGi_OTG_BLANK_CONTROL, OTGi_OTG_STATUS, OTGi_OTG_STATUS_FRAME_COUNT,
// OTGi_OTG_MASTER_EN. Incrementos: HUBP +0xdc, DPP +0x16b, OTG +0x80.
static const uint16_t kPant4Off[PANT4_NREG] = {
	// pipe 0
	0x05f3, 0x060a, 0x060b, 0x05ea, 0x0607, 0x05e5, 0x0cc5, 0x0cc6, 0x1b41, 0x1b42, 0x1b49, 0x1b4c, 0x1b5c,
	// pipe 1
	0x06cf, 0x06e6, 0x06e7, 0x06c6, 0x06e3, 0x06c1, 0x0e30, 0x0e31, 0x1bc1, 0x1bc2, 0x1bc9, 0x1bcc, 0x1bdc,
	// pipe 2
	0x07ab, 0x07c2, 0x07c3, 0x07a2, 0x07bf, 0x079d, 0x0f9b, 0x0f9c, 0x1c41, 0x1c42, 0x1c49, 0x1c4c, 0x1c5c,
	// pipe 3
	0x0887, 0x089e, 0x089f, 0x087e, 0x089b, 0x0879, 0x1106, 0x1107, 0x1cc1, 0x1cc2, 0x1cc9, 0x1ccc, 0x1cdc,
};
static_assert(sizeof(kPant4Off) / sizeof(kPant4Off[0]) == PANT4_NREG, "kPant4Off");
typedef struct PantSnap {
	uint32_t t;
	uint32_t v[PANT_NREG];
	uint32_t v4[PANT4_NREG];  // ficha 0022 (p1): 4 pipes en el mismo instante
	uint8_t ok;
	uint8_t ok4;        // 1 si v4 se leyo con gBar5Len > 0x34C0+0x1cdc
	uint8_t valid;      // solo A: gDispPatched==0 en la captura
	uint8_t dsrc;       // solo D: 1 transicion >=60s, 2 fallback 90-95s, 3 al publicar, 4 ultimo
} PantSnap;
static PantSnap gPantSnap[5];
static PantSnap gPantPrev, gPantLatest;
static uint32_t gPantB1Pre[PANT_NREG];
static bool gPantB1PreOk;
static volatile uint32_t gPantReads, gPantSkips, gPantB1T;
static volatile int gPantCTaken;
static int gPantDState;                 // 0 ninguna, 1 fallback, 2 transicion

static inline uint32_t pantRd(uint32_t off)
{
	uint64_t idx = (uint64_t)PANT_BASE + off;
	volatile uint32_t *r = gBar5;
	if (!r || idx >= gBar5Len) return 0xbad0bad0u;
	return r[idx];
}
// Copia 61 dwords de solo lectura; guardas: activa, despierto, sin reset 0016, BAR5 valido.
static bool pantRead(PantSnap *s)
{
	if (!gPantOn) return false;
	if (gSleeping) repSite(RP_S_PAN);
	if (gSleeping || gCtxInReset > 0 || !gBar5 || gBar5Len <= (uint64_t)(PANT_BASE + 0x1b8a)) {
		__sync_fetch_and_add(&gPantSkips, 1u);
		return false;
	}
	s->t = (uint32_t)uptimeSeconds();
	for (unsigned i = 0; i < PANT_NREG; i++) s->v[i] = pantRd(kPantOff[i]);
	// ficha 0022 (p1): 4 pipes en paralelo; cota propia 0x34C0+0x1cdc antes de leer.
	if (gBar5Len > (uint64_t)(PANT_BASE + PANT4_MAX)) {
		for (unsigned i = 0; i < PANT4_NREG; i++) s->v4[i] = pantRd(kPant4Off[i]);
		s->ok4 = 1;
	}
	s->ok = 1;
	__sync_fetch_and_add(&gPantReads, 1u);
	return true;
}
// Disparo C desde rceTxnHb (primer flip al presentador): solo copia estatica.
static void pantTxnHook(void)
{
	if (!gPantOn || gPantSnap[PANT_C].ok) return;
	if (gSleeping) repSite(RP_S_PTX);
	if (gSleeping || gCtxInReset > 0) return;
	if (!__sync_bool_compare_and_swap(&gPantCTaken, 0, 1)) return;
	PantSnap cur;
	memset(&cur, 0, sizeof(cur));
	if (!pantRead(&cur)) { gPantCTaken = 0; return; }
	gPantSnap[PANT_C] = cur;
	__sync_synchronize();
}
// dcn: de solo lectura (mismo formato que gDcn, sin escribir INT_EN/DEST ni llamar dcnIrqSnapshot).
static void pantDcnRead(char *out, size_t cap)
{
	if (!out || cap == 0) return;
	out[0] = 0;
	if (gSleeping) repSite(RP_S_PDC);
	if (gSleeping || gCtxInReset > 0 || !gBar5) { snprintf(out, cap, "guard"); return; }
	size_t o = (size_t)snprintf(out, cap, "fx=%u ie=%u ", gDcnFixed, gDcnIeSet);
	for (uint32_t n = 0; n < 4; n++) {
		if (o + 1 >= cap) break;
		int m = snprintf(out + o, cap - o, "o%u:%x/%x/%x/%x ", n, pantRd(0x1b8a + 0x80 * n),
		                 pantRd(0x1b63 + 0x80 * n), pantRd(0x620 + 0xdc * n), pantRd(0x154 + n));
		if (m <= 0) break;
		o += (size_t)m;
		if (o >= cap) { o = cap - 1; break; }
	}
	if (o + 1 < cap) snprintf(out + o, cap - o, "hd=%x/%x dm=%x/%x/%x", pantRd(0x14d), pantRd(0x14f),
	                          pantRd(0x326f), pantRd(0x3271), pantRd(0x32a0));
}
static void pantCat(char *dst, size_t cap, size_t *po, const char *s)
{
	size_t o = *po;
	if (o + 1 >= cap) return;
	size_t n = strlen(s);
	if (n > cap - 1 - o) n = cap - 1 - o;
	memcpy(dst + o, s, n);
	o += n;
	dst[o] = 0;
	*po = o;
}
static void pantCatf(char *dst, size_t cap, size_t *po, const char *fmt, ...)
{
	if (*po + 1 >= cap) return;
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(dst + *po, cap - *po, fmt, ap);
	va_end(ap);
	if (n > 0) {
		size_t adv = (size_t)n;
		if (adv >= cap - *po) adv = cap - 1 - *po;
		*po += adv;
	}
}
static const char *const kPantName[5] = { "A", "B1", "B2", "C", "D" };
// Resumen compacto P2 (ficha 0020 (c)) para renoirlab-pant; p2=off si no esta instalado.
static void pantP2Rec(char *dst, size_t cap, size_t *po, const P2Rec *r)
{
	if (r->hasRes)
		pantCatf(dst, cap, po, "fb=%x,res1=%llx,fmt=%x,fl8=%x,d8=%x,dispA=%u,518=%u,ret=%u",
		         (unsigned)r->fb, (unsigned long long)r->res1, (unsigned)r->fmt,
		         (unsigned)r->fl8, (unsigned)r->d8, (unsigned)r->dispA, (unsigned)r->b518, (unsigned)r->ret);
	else
		pantCatf(dst, cap, po, "fb=%x,res1=0,dispA=%u,518=%u,ret=%u",
		         (unsigned)r->fb, (unsigned)r->dispA, (unsigned)r->b518, (unsigned)r->ret);
}
static void pantP2Append(char *dst, size_t cap, size_t *po)
{
	if (!gP2On) {
		if (gP2FailMsg[0]) pantCatf(dst, cap, po, "p2=off;p2fail=%s;", gP2FailMsg);
		else pantCat(dst, cap, po, "p2=off;");
		return;
	}
	uint32_t calls = __atomic_load_n(&gP2Calls, __ATOMIC_RELAXED);
	uint32_t r0 = __atomic_load_n(&gP2Ret0, __ATOMIC_RELAXED);
	uint32_t r1 = __atomic_load_n(&gP2Ret1, __ATOMIC_RELAXED);
	pantCatf(dst, cap, po, "p2=[calls=%u,ret0=%u,ret1=%u,first=", (unsigned)calls, (unsigned)r0, (unsigned)r1);
	uint32_t n1 = calls < P2_FIRST ? calls : P2_FIRST;
	if (!n1) pantCat(dst, cap, po, "-");
	for (uint32_t i = 0; i < n1; i++) {
		if (i) pantCat(dst, cap, po, ";");
		pantP2Rec(dst, cap, po, &gP2First[i]);
	}
	pantCat(dst, cap, po, ",fails=");
	uint32_t nf = r0 < P2_FMAX ? r0 : P2_FMAX;
	if (!nf) pantCat(dst, cap, po, "-");
	for (uint32_t i = 0; i < nf; i++) {
		if (i) pantCat(dst, cap, po, ";");
		pantP2Rec(dst, cap, po, &gP2Fail[i]);
	}
	if (r0 > P2_FMAX) pantCatf(dst, cap, po, ";+%u", (unsigned)(r0 - P2_FMAX));
	pantCat(dst, cap, po, "];");
}
// Cuerpo de renoirlab-pant: resumen P2 (o p2=off) + leyenda de offsets + snapshots A/B1/B2/C/D.
static void pantBuildBody(char *dst, size_t cap)
{
	size_t o = 0;
	dst[0] = 0;
	pantP2Append(dst, cap, &o);
	pantCatf(dst, cap, &o, "rd=%u;skip=%u;r=", (unsigned)gPantReads, (unsigned)gPantSkips);
	for (unsigned i = 0; i < PANT_NREG; i++) pantCatf(dst, cap, &o, "%s%x", i ? "," : "", (unsigned)kPantOff[i]);
	pantCat(dst, cap, &o, ";");
	// A solo es valida como estado del firmware si se capturo con gDispPatched==0 y t_A < t_B1.
	bool aval = gPantSnap[PANT_A].ok && gPantSnap[PANT_A].valid &&
	            (!gPantSnap[PANT_B1].ok || gPantSnap[PANT_A].t < gPantSnap[PANT_B1].t);
	for (unsigned k = 0; k < 5; k++) {
		const PantSnap *s = &gPantSnap[k];
		if (!s->ok) { pantCatf(dst, cap, &o, "%s:na;", kPantName[k]); continue; }
		pantCatf(dst, cap, &o, "%s:t=%u,tr=%s", kPantName[k], (unsigned)s->t, kPantName[k]);
		if (k == PANT_A) pantCatf(dst, cap, &o, ",st=%s", aval ? "valida" : "primera_muestra");
		if (k == PANT_B1 && gPantB1PreOk) {
			pantCat(dst, cap, &o, ",chg=");
			bool first = true;
			for (unsigned i = 0; i < PANT_NREG; i++) {
				if (gPantB1Pre[i] == s->v[i]) continue;
				if (o + 40 >= cap) { pantCat(dst, cap, &o, "..+"); break; }
				pantCatf(dst, cap, &o, "%s%x:%x>%x", first ? "" : ",", (unsigned)kPantOff[i],
				         (unsigned)gPantB1Pre[i], (unsigned)s->v[i]);
				first = false;
			}
			if (first) pantCat(dst, cap, &o, "-");
		}
		if (k == PANT_D) {
			const char *src = s->dsrc == 1 ? "tr" : s->dsrc == 2 ? "fb" : s->dsrc == 3 ? "pub" : s->dsrc == 4 ? "last" : "?";
			pantCatf(dst, cap, &o, ",src=%s", src);
		}
		pantCat(dst, cap, &o, ",v=");
		for (unsigned i = 0; i < PANT_NREG; i++) pantCatf(dst, cap, &o, "%s%x", i ? "," : "", (unsigned)s->v[i]);
		pantCat(dst, cap, &o, ";");
	}
}
// Cuerpo de renoirlab-pant4 (ficha 0022 (p1)): leyenda r4= de los 52 offsets y
// snapshots A/B1/B2/C/D con t, st en A, src en D y v= de 52 dwords crudos.
static void pantBuildBody4(char *dst, size_t cap)
{
	size_t o = 0;
	dst[0] = 0;
	pantCat(dst, cap, &o, "r4=");
	for (unsigned i = 0; i < PANT4_NREG; i++) pantCatf(dst, cap, &o, "%s%x", i ? "," : "", (unsigned)kPant4Off[i]);
	pantCat(dst, cap, &o, ";");
	// Misma etiqueta A que renoirlab-pant: valida si gDispPatched==0 y t_A < t_B1.
	bool aval = gPantSnap[PANT_A].ok && gPantSnap[PANT_A].valid &&
	            (!gPantSnap[PANT_B1].ok || gPantSnap[PANT_A].t < gPantSnap[PANT_B1].t);
	for (unsigned k = 0; k < 5; k++) {
		const PantSnap *s = &gPantSnap[k];
		if (!s->ok || !s->ok4) { pantCatf(dst, cap, &o, "%s:na;", kPantName[k]); continue; }
		pantCatf(dst, cap, &o, "%s:t=%u", kPantName[k], (unsigned)s->t);
		if (k == PANT_A) pantCatf(dst, cap, &o, ",st=%s", aval ? "valida" : "primera_muestra");
		if (k == PANT_D) {
			const char *src = s->dsrc == 1 ? "tr" : s->dsrc == 2 ? "fb" : s->dsrc == 3 ? "pub" : s->dsrc == 4 ? "last" : "?";
			pantCatf(dst, cap, &o, ",src=%s", src);
		}
		pantCat(dst, cap, &o, ",v=");
		for (unsigned i = 0; i < PANT4_NREG; i++) pantCatf(dst, cap, &o, "%s%x", i ? "," : "", (unsigned)s->v4[i]);
		pantCat(dst, cap, &o, ";");
	}
}
// Cuerpo de renoirlab-p2list (ficha 0022 (p2)): p2l=off si P2 no esta instalado;
// si instalado p2l=[legacy=,caps=,skip=;fb0..fb3] con c=count, n=min(count,16),
// +resto si count>n, l=reg:val,... y na si no hubo captura.
static void pantBuildP2List(char *dst, size_t cap)
{
	size_t o = 0;
	dst[0] = 0;
	if (!gP2On) { pantCat(dst, cap, &o, "p2l=off"); return; }
	uint32_t legacy = __atomic_load_n(&gP2ListLegacy, __ATOMIC_RELAXED);
	uint32_t caps = __atomic_load_n(&gP2ListCaps, __ATOMIC_RELAXED);
	uint32_t skip = __atomic_load_n(&gP2ListSkips, __ATOMIC_RELAXED);
	pantCatf(dst, cap, &o, "p2l=[legacy=%u,caps=%u,skip=%u", (unsigned)legacy, (unsigned)caps, (unsigned)skip);
	for (unsigned fb = 0; fb < P2_LIST_FB; fb++) {
		const P2ListCap *c = &gP2List[fb];
		pantCatf(dst, cap, &o, ";fb%u=", fb);
		if (!c->ok || c->n == 0 || c->n > P2_LIST_N || c->count < c->n) { pantCat(dst, cap, &o, "na"); continue; }
		pantCatf(dst, cap, &o, "c=%u,n=%u", (unsigned)c->count, (unsigned)c->n);
		if (c->count > c->n) pantCatf(dst, cap, &o, "+%u", (unsigned)(c->count - c->n));
		pantCat(dst, cap, &o, ",l=");
		for (unsigned i = 0; i < c->n; i++)
			pantCatf(dst, cap, &o, "%s%x:%x", i ? "," : "", (unsigned)c->e[i].reg, (unsigned)c->e[i].val);
	}
	pantCat(dst, cap, &o, "]");
}
// Cuerpo de renoirlab-dalupd (ficha 0026 (ii-b)): contador read-only de
// updateSurfaceInfo. hook=off con -rceNoFlipOpt1; FAIL con Flip Option 1 activo y fallo
// de verificacion/instalacion (o cadena flipopt no lista); on si instalado.
static void pantBuildDalUpd(char *dst, size_t cap)
{
	size_t o = 0;
	dst[0] = 0;
	const char *hook = "off";
	if (gFlipOpt1)
		hook = (__atomic_load_n(&gFlipOpt1Ready, __ATOMIC_RELAXED) &&
		        __atomic_load_n(&gDalUpdHookOk, __ATOMIC_RELAXED)) ? "on" : "FAIL";
	uint32_t calls = __atomic_load_n(&gDalUpdCalls, __ATOMIC_RELAXED);
	uint32_t last = __atomic_load_n(&gDalUpdLast, __ATOMIC_RELAXED);
	uint32_t err = __atomic_load_n(&gDalUpdErr, __ATOMIC_RELAXED);
	static const char *const stepName[8] = { "0", "run", "i", "ii", "iib", "iii", "iv", "ok" };
	int st = __atomic_load_n(&gFlipOpt1Step, __ATOMIC_RELAXED);
	if (__atomic_load_n(&gFlipOpt1Once, __ATOMIC_ACQUIRE) == 1) st = 1;
	if (st < 0 || st > 7) st = 0;
	char why[sizeof(gFlipOpt1Why)];
	why[0] = 0;
	if (__atomic_load_n(&gFlipOpt1Once, __ATOMIC_ACQUIRE) == 2) memcpy(why, gFlipOpt1Why, sizeof(why));
	why[sizeof(why) - 1] = 0;
	uint32_t skip = __atomic_load_n(&gFlipOpt1Skip, __ATOMIC_RELAXED);
	pantCatf(dst, cap, &o, "dalupd=[hook=%s,step=%s,skip=%u,why=%s,calls=%u,last=%x,err=%u]",
	         hook, stepName[st], skip, why, calls, last, err);
}
// Cuerpo de renoirlab-bwbox (ficha 0029): sonda de SOLO LECTURA de las globales de X6000FB
// rn_bw_params (+0x2bbfa0), dcn2_1_soc.clock_limits (+0x2bcaa8) y num_states (+0x2bce08)
// sobre gFbImg. cl se lee como uint64_t crudo y se publica con %llx (sin double en el kext).
static void pantBuildBwBox(char *dst, size_t cap)
{
	size_t o = 0;
	dst[0] = 0;
	if (!gFbImg) {
		pantCatf(dst, cap, &o, "bwbox=[ok=0;why=nofbimg]");
		return;
	}
	if (*(const volatile uint32_t *)(uintptr_t)gFbImg != 0xFEEDFACF) {
		pantCatf(dst, cap, &o, "bwbox=[ok=0;why=badbase]");
		return;
	}
	const uint64_t bw = gFbImg + 0x2bbfa0ULL;
	const uint64_t cl = gFbImg + 0x2bcaa8ULL;
	const uint64_t nstA = gFbImg + 0x2bce08ULL;
	uint32_t ne = *(const volatile uint32_t *)(uintptr_t)(bw + 0x12cULL);
	uint32_t nst = *(const volatile uint32_t *)(uintptr_t)nstA;
	uint32_t nck = ne > 8 ? 8 : ne;
	uint32_t ncl = nst > 8 ? 8 : nst;
	pantCatf(dst, cap, &o, "bwbox=[ok=1;ne=%u;nst=%u;ck=", (unsigned)ne, (unsigned)nst);
	if (ne == 0) pantCat(dst, cap, &o, "-");
	for (uint32_t i = 0; i < nck; i++) {
		uint64_t e = bw + 0x0cULL + 0x24ULL * i;
		uint32_t volt = *(const volatile uint32_t *)(uintptr_t)(e + 0x00);
		uint32_t dcf  = *(const volatile uint32_t *)(uintptr_t)(e + 0x04);
		uint32_t fclk = *(const volatile uint32_t *)(uintptr_t)(e + 0x08);
		uint32_t mem  = *(const volatile uint32_t *)(uintptr_t)(e + 0x0c);
		uint32_t soc  = *(const volatile uint32_t *)(uintptr_t)(e + 0x10);
		pantCatf(dst, cap, &o, "%s%u:%u/%u/%u/%u/%u", i ? "," : "", (unsigned)i,
		         (unsigned)volt, (unsigned)dcf, (unsigned)fclk, (unsigned)soc, (unsigned)mem);
	}
	pantCat(dst, cap, &o, ";cl=");
	if (nst == 0) pantCat(dst, cap, &o, "-");
	else for (uint32_t i = 0; i <= ncl; i++) {
		uint64_t e = cl + 0x60ULL * i;
		uint64_t dcf  = *(const volatile uint64_t *)(uintptr_t)(e + 0x10);
		uint64_t soc  = *(const volatile uint64_t *)(uintptr_t)(e + 0x18);
		uint64_t dram = *(const volatile uint64_t *)(uintptr_t)(e + 0x28);
		uint64_t fclk = *(const volatile uint64_t *)(uintptr_t)(e + 0x30);
		pantCatf(dst, cap, &o, "%s%u:%llx/%llx/%llx/%llx", i ? "," : "", (unsigned)i,
		         (unsigned long long)dcf, (unsigned long long)soc,
		         (unsigned long long)dram, (unsigned long long)fclk);
	}
	if (ne > 8 || nst > 8) pantCat(dst, cap, &o, ";cap=1");
	pantCat(dst, cap, &o, "]");
}
// Cuerpo de renoirlab-pant2: estado de driver para atribucion + dcn: solo lectura.
static void pantBuild2(char *dst, size_t cap)
{
	size_t o = 0;
	dst[0] = 0;
	char t5b[256];
	t5Format(t5b, sizeof(t5b));
	char dcnb[700];
	pantDcnRead(dcnb, sizeof(dcnb));
	const char *tail = gAccLog;
	size_t n = gAccLogLen;
	if (n > 420) tail = gAccLog + (n - 420);
	pantCatf(dst, cap, &o, "vphys=%llx vsz=%llx x5b=%llx fb=%llx ",
	         (unsigned long long)gVramPhys, (unsigned long long)gVramSize,
	         (unsigned long long)gX5Base, (unsigned long long)gFbImg);
	pantCatf(dst, cap, &o, "txn=[%s] ", gTxn[0] ? gTxn : "-");
	pantCatf(dst, cap, &o, "nb=[vbl=%u g=%ums/%ums n=%u vu=%u vs=%u o=%u] ",
	         (unsigned)gNbCount[0], (unsigned)(gNbGapN ? gNbGapSum / gNbGapN : 0),
	         (unsigned)gNbGapMax, (unsigned)gNbGapN, (unsigned)gNbCount[1],
	         (unsigned)gNbCount[2], (unsigned)gNbCount[3]);
	pantCatf(dst, cap, &o, "nbev=[b0=%llx b8=%llx e0=%llx e8=%llx c8=%llx d0=%llx] ",
	         (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89B0) : 0),
	         (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89B8) : 0),
	         (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89E0) : 0),
	         (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89E8) : 0),
	         (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89C8) : 0),
	         (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89D0) : 0));
	pantCatf(dst, cap, &o, "%s ", t5b);
	pantCatf(dst, cap, &o, "acc=[%s] dcnRO=[%s]", tail, dcnb);
}
// Publica un cuerpo en NVRAM con cabecera fresca b=/t= y tope 1800 por clave; si no cabe,
// reparte en claves adicionales con la misma cabecera: baseKey, baseKey+"b", baseKey+"c"...
static void pantPutKeys(const char *baseKey, const char *body)
{
	char hdr[48];
	snprintf(hdr, sizeof(hdr), "b=%x t=%llu ", (unsigned)gBootTag, (unsigned long long)uptimeSeconds());
	size_t hlen = strlen(hdr);
	size_t cap = 1800 - hlen - 8;   // "p=9/9 " = 6 chars; margen para el marcador de parte
	size_t total = strlen(body);
	size_t parts = (total + cap - 1) / cap;
	if (parts < 1) parts = 1;
	if (parts > 9) parts = 9;
	static char val[1801];
	char key[48];
	size_t off = 0;
	for (size_t i = 0; i < parts; i++) {
		if (i == 0) snprintf(key, sizeof(key), "%s", baseKey);
		else snprintf(key, sizeof(key), "%s%c", baseKey, (char)('a' + (int)i));
		size_t remain = total > off ? total - off : 0;
		size_t take = remain > cap ? cap : remain;
		int vl = snprintf(val, sizeof(val), "%sp=%u/%u ", hdr, (unsigned)(i + 1), (unsigned)parts);
		size_t vn = vl > 0 ? (size_t)vl : 0;
		if (vn > sizeof(val) - 1) vn = sizeof(val) - 1;
		memcpy(val + vn, body + off, take);
		size_t tot = vn + take;
		if (i + 1 == parts && remain > take) {
			if (tot > 1797) tot = 1797;
			val[tot++] = '.'; val[tot++] = '.'; val[tot++] = '+';
		}
		val[tot] = 0;
		putNvramRaw(key, val);
		nvramForceSync(key);
		off += take;
	}
}
static void pantPublish(void)
{
	if (!gPantOn) return;
	__sync_synchronize();
	if (!gPantSnap[PANT_D].ok) {
		PantSnap d;
		memset(&d, 0, sizeof(d));
		if (pantRead(&d)) {
			d.dsrc = 3;
			gPantSnap[PANT_D] = d;
		} else if (gPantLatest.ok) {
			PantSnap l = gPantLatest;
			l.dsrc = 4;
			gPantSnap[PANT_D] = l;
		}
	}
	static char body1[16384];
	static char body2[4096];
	static char body4[8192];
	static char bodyP2L[4096];
	static char bodyDal[256];
	static char bodyBw[2048];
	pantBuildBody(body1, sizeof(body1));
	pantPutKeys("renoirlab-pant", body1);
	pantBuild2(body2, sizeof(body2));
	pantPutKeys("renoirlab-pant2", body2);
	pantBuildBody4(body4, sizeof(body4));
	pantPutKeys("renoirlab-pant4", body4);
	pantBuildP2List(bodyP2L, sizeof(bodyP2L));
	pantPutKeys("renoirlab-p2list", bodyP2L);
	pantBuildDalUpd(bodyDal, sizeof(bodyDal));
	pantPutKeys("renoirlab-dalupd", bodyDal);
	pantBuildBwBox(bodyBw, sizeof(bodyBw));
	pantPutKeys("renoirlab-bwbox", bodyBw);
}
// Ficha 0031: publicacion de la sonda H6 (independiente de gPantOn), desde el hilo de dump.
static void h6Publish(void)
{
	if (!gH6On) return;
	__sync_synchronize();
	char body[256];
	if (gH6Why) {
		snprintf(body, sizeof(body), "h6=[ok=0;why=patch%u%s]", (unsigned)gH6Why, gH6RestoreFail ? ";restore=FAIL" : "");
	} else if (!gH6Tried) {
		snprintf(body, sizeof(body), "h6=[ok=0;why=noinst]");
	} else if (gH6Cap != 2) {
		snprintf(body, sizeof(body), "h6=[ok=0;why=nocap]");
	} else {
		static const char *const brn[6] = { "vlevel", "mpo", "odm1", "odm2", "dsc", "other" };
		uint64_t ns = 0;
		absolutetime_to_nanoseconds(gH6C.abs, &ns);
		snprintf(body, sizeof(body),
		         "h6=[ok=1;t=%llu;br=%s;vl1=%d;vl2=%d;nst=%u;p2=%u;pipe=%u;st=%u;idx=%u]",
		         (unsigned long long)(ns / 1000000000ULL), brn[gH6C.br < 6 ? gH6C.br : 5],
		         (int)gH6C.vl1, (int)gH6C.vl2, gH6C.nst, gH6C.p2, gH6C.pipe, gH6C.st, gH6C.idx);
	}
	pantPutKeys("renoirlab-h6", body);
}
// Ficha 0034: publica el estado del swizzle 0 (-rceNoSwz0 lo apaga) en renoirlab-swz (clave propia, corta, sin truncar).
static void swz0Publish(void)
{
	char body[96];
	__sync_synchronize();
	if (gSwz0Dbg[0]) snprintf(body, sizeof(body), "swz=[%s;%s]", swz0Text(), gSwz0Dbg);
	else snprintf(body, sizeof(body), "swz=[%s]", swz0Text());
	pantPutKeys("renoirlab-swz", body);
}
// Hilo de sondeo P1 (~200 ms): A en la primera lectura; B1 en el primer cambio del
// subconjunto clave; B2 si hay segundo cambio <10 s; D en primer cambio >=60 s o
// fallback en la ventana ~90-95 s; hasta ~180 s.
static void pantallaThread(void *, wait_result_t)
{
	if (!gPantOn) return;
	accMark("pantalla:on");
	for (unsigned i = 0; i < 1500 && !(gBar5 && gBar5Len > (uint64_t)(PANT_BASE + 0x1b8a)); i++) IOSleep(50);
	if (!(gBar5 && gBar5Len > (uint64_t)(PANT_BASE + 0x1b8a))) { accMark("pantalla:FAIL nobar5"); return; }
	for (;;) {
		if ((uint32_t)uptimeSeconds() >= 180u) break;
		PantSnap cur;
		memset(&cur, 0, sizeof(cur));
		if (pantRead(&cur)) {
			gPantLatest = cur;
			if (!gPantSnap[PANT_A].ok) {
				cur.valid = (gDispPatched == 0) ? 1 : 0;
				gPantSnap[PANT_A] = cur;
				gPantPrev = cur;
			} else {
				bool chg = false;
				for (unsigned i = 0; i < PANT_KEYN; i++)
					if (cur.v[i] != gPantPrev.v[i]) { chg = true; break; }
				if (chg) {
					if (!gPantSnap[PANT_B1].ok) {
						gPantSnap[PANT_B1] = cur;
						for (unsigned i = 0; i < PANT_NREG; i++) gPantB1Pre[i] = gPantPrev.v[i];
						gPantB1PreOk = true;
						gPantB1T = cur.t;
					} else if (!gPantSnap[PANT_B2].ok && cur.t >= gPantB1T && (cur.t - gPantB1T) < 10u) {
						gPantSnap[PANT_B2] = cur;
					}
					if (cur.t >= 60u && gPantDState != 2) {
						PantSnap d = cur;
						d.dsrc = 1;
						gPantSnap[PANT_D] = d;
						gPantDState = 2;
					}
				}
				if (gPantDState == 0 && cur.t >= 90u) {
					PantSnap d = cur;
					d.dsrc = 2;
					gPantSnap[PANT_D] = d;
					gPantDState = 1;
				}
				gPantPrev = cur;
			}
		}
		IOSleep(200);
	}
}
// v57: bloque DCN de solo lectura (registros de interrupcion de pantalla y fallos de MMHUB).
#define DCN_N 23
static uint32_t gDcnGood[DCN_N], gDcnNow[DCN_N];
static unsigned dcnList(uint32_t *a)
{
	const uint32_t B = 0x34C0;
	unsigned k = 0;
	for (uint32_t n = 0; n < 4; n++) {
		a[k++] = B + 0x1b63 + 0x80 * n; a[k++] = B + 0x1b8a + 0x80 * n;
		a[k++] = B + 0x154 + n;
		a[k++] = B + 0x620 + 0xDC * n;
	}
	a[k++] = B + 0x14d; a[k++] = B + 0x14f; a[k++] = B + 0x326f; a[k++] = B + 0x3271; a[k++] = B + 0x32a0;
	a[k++] = 0x1A68b; a[k++] = 0x1A68c;
	return k;
}
static void snapDcn(volatile uint32_t *r, uint32_t *buf)
{
	uint32_t a[DCN_N];
	unsigned n = dcnList(a);
	for (unsigned i = 0; i < n && i < DCN_N; i++) buf[i] = (a[i] < gBar5Len) ? r[a[i]] : 0xbad0bad0;
}
static void dcnDiff(char *out, size_t sz)
{
	uint32_t a[DCN_N];
	unsigned n = dcnList(a);
	size_t o = 0;
	out[0] = 0;
	for (unsigned i = 0; i < n && i < DCN_N; i++) {
		if (gDcnGood[i] == gDcnNow[i]) continue;
		if (o + 30 > sz) break;
		o += (size_t)snprintf(out + o, sz - o, "%x:%x>%x;", a[i], gDcnGood[i], gDcnNow[i]);
	}
	if (!out[0]) snprintf(out, sz, "sin-cambios");
}
// Foto BUENA (una vez, tras el bucle de 75 s, solo si el IH ya atendio interrupciones).
static void wakeGoodPhoto(volatile uint32_t *r)
{
	if (!gWakePci || gBar5Len <= 0x1A834 || gIhGp == 0) return;
	snapRegs(r, gSnapGood);
	snapPci(gWakePci, gPciGood);
	uint8_t off = 0;
	if (gWakePci->findPCICapability(kIOPCIMSICapability, &off) && off) { gMsiOff = off; readMsi(gWakePci, gGoodMsi); }
	gGoodIh[0] = r[0x1120]; gGoodIh[1] = r[0x1123]; gGoodIh[2] = r[0x1124];
	gGoodGp = gIhGp; gGoodSr = gIhSr;
	for (unsigned i = 0; i < 32; i++) gSiGood[i] = gSiState[i];
	ihRingHist(r, true, &gHgood);
	ihRingCp(r, &gHcpGood);
	gCpGoodMask = 0;
	for (unsigned i = 0; i < 11; i++) {
		uint32_t v = r[kCpRegs[i]];
		if (v != 0xffffffffu) { gCpGood[i] = v; gCpGoodMask |= 1u << i; }
	}
	snapDcn(r, gDcnGood);
	gSnapGoodOk = true;
	char b[240];
	snprintf(b, sizeof(b), "b=%x ih=%x/%x/%x msi=%x/%x/%x/%x gp=%u sr=%u", gBootTag,
	         gGoodIh[0], gGoodIh[1], gGoodIh[2], gGoodMsi[0], gGoodMsi[1], gGoodMsi[2], gGoodMsi[3], gGoodGp, gGoodSr);
	wakeReg("RenoirWakeGood", b);
}
static uint64_t wakeMs(void)
{
	uint64_t abs = 0, ns = 0;
	clock_get_uptime(&abs);
	absolutetime_to_nanoseconds(abs, &ns);
	return ns / 1000000ULL;
}
// Publica el estado de un despertar. mode 0: solo IORegistry; 1 (det): ademas NVRAM + sync normal (el
// unico); 2 (10s): NVRAM + sync forzado. false si algun registro lee 0xffffffff.
static bool wakePublish(volatile uint32_t *r, unsigned seq, const char *regKey, int mode, const char *k, unsigned rew)
{
	const uint32_t RPTR = 0x12e3, WPTR = 0x12e5, ST = 0x1285;
	uint32_t st = r[ST], rp = r[RPTR], wp = r[WPTR];
	uint32_t ic = r[0x1120], ir = r[0x1123], iw = r[0x1124], fs = r[0x1A68b], fa = r[0x1A68c];
	char t5b[256];
	t5Format(t5b, sizeof(t5b));
	char b[960];
	snprintf(b, sizeof(b),
	    "b=%x w=%u k=%s t=%u pre=%x/%x/%x/%x/%x/%x/%x/%x post=%x/%x/%x/%x/%x/%x/%x/%x smu=%x rew=%u+%u st=%x rp=%x wp=%x rst=%u/%x/%x"
	    " ren=%u en=%x/%x/%x/%x/%x ih=%x/%x/%x gp=%u sr=%u fault=%x/%x kick=%u/%u msifix=%u %s",
	    gBootTag, seq, k, (unsigned)uptimeSeconds(),
	    gWakePre[0], gWakePre[1], gWakePre[2], gWakePre[3], gWakePre[4], gWakePre[5], gWakePre[6], gWakePre[7],
	    gWakePost[0], gWakePost[1], gWakePost[2], gWakePost[3], gWakePost[4], gWakePost[5], gWakePost[6], gWakePost[7],
	    gWakeResp, gWakeRew, rew, st, rp, wp, gSdRst, gSdRstPre, gSdRstPost,
	    gIhReEn, gIhEn[0], gIhEn[1], gIhEn[2], gIhEn[3], gIhEn[4], ic, ir, iw, gIhGp, gIhSr, fs, fa,
	    gIhKick, gIhKickOk, gMsiFix, t5b);
	wakeReg(regKey, b);
	if (mode == 1) { putNvramRaw("renoirlab-wake", b); nvramForceSync("renoirlab-wake"); }   // v58: sync forzado
	else if (mode == 2) { putNvramRaw("renoirlab-wake10", b); nvramForceSync("renoirlab-wake10"); }
	return st != 0xffffffff && rp != 0xffffffff && wp != 0xffffffff && ic != 0xffffffff;
}
static void wakeEnd(unsigned seq, char why)
{
	char b[64];
	snprintf(b, sizeof(b), "b=%x w=%u e=%c t=%u", gBootTag, seq, why, (unsigned)uptimeSeconds());
	wakeReg("RenoirWakeEnd", b);
	// v58: salida antes de tiempo (todo menos 't') tambien a NVRAM con sync forzado
	if (why != 't') { putNvramRaw("renoirlab-wakeend", b); nvramForceSync("renoirlab-wakeend"); }
}
// v58 boot, solo lectura: 10 muestras cada 500 ms de GFXOFF/GFXCLK/FCLK y min/max del firmware ->
// renoirlab-pmb (sync forzado). Permite comprobar el SMU sin suspender. Solo desde el hilo.
static void pmBootSample(volatile uint32_t *r)
{
	if (gNoPmWake || gNoWakeFix || gBar5Len <= PM_GFXOFF_REG + 1) return;
	memset(&gPm, 0, sizeof(gPm));
	gPm.gfxMin = gPm.fclkMin = 0xffffffffu;
	uint32_t a = 0;
	gPm.rs[0] = smuQuery(r, PM_MSG_GETMINGFXCLK, 0, &a); gPm.fwMin = a;
	gPm.rs[1] = smuQuery(r, PM_MSG_GETMAXGFXCLK, 0, &a); gPm.fwMax = a;
	if (gSleeping) repSite(RP_S_PMB);
	for (unsigned i = 0; i < 10 && !gSleeping; i++) {
		uint32_t st = gfxoffStatus(r), g = 0, f = 0;
		gPm.st[st & 3]++;
		uint32_t rg = smuQuery(r, PM_MSG_GETGFXCLK, 0, &g);
		uint32_t rf = smuQuery(r, PM_MSG_GETFCLK, 0, &f);
		gPm.rs[2] = rg; gPm.rs[3] = rf;
		if (rg) { gPm.ok++; if (g > gPm.gfxMax) gPm.gfxMax = g; if (g < gPm.gfxMin) gPm.gfxMin = g; } else gPm.to++;
		if (rf) { if (f > gPm.fclkMax) gPm.fclkMax = f; if (f < gPm.fclkMin) gPm.fclkMin = f; } else gPm.to++;
		IOSleep(500);
	}
	char b[240];
	snprintf(b, sizeof(b), "st=%u.%u.%u.%u gfx=%u/%u fclk=%u/%u fw=%u/%u rs=%x.%x.%x.%x ok=%u to=%u",
	         gPm.st[0], gPm.st[1], gPm.st[2], gPm.st[3], gPm.gfxMin == 0xffffffffu ? 0 : gPm.gfxMin, gPm.gfxMax,
	         gPm.fclkMin == 0xffffffffu ? 0 : gPm.fclkMin, gPm.fclkMax, gPm.fwMin, gPm.fwMax,
	         gPm.rs[0], gPm.rs[1], gPm.rs[2], gPm.rs[3], gPm.ok, gPm.to);
	wakeNv("renoirlab-pmb", b, sizeof(b));
}
// v58 despertar: muestreo cada 250 ms (10 s) y 1 s (hasta 60 s); DisableGfxOff a +1 s, +5 s y despues solo si
// estado != 2 (max 10, >= 1 s entre envios); GFXCLK/FCLK 1/s; SetHardMinGfxClk una sola vez si el maximo de
// GFXCLK de 5 s seguidos (desde +5 s) < 60 % del maximo del boot. Serie compacta t(0,1 s):estado[/gfx/fclk].
struct PmWake {
	uint64_t nextMs, lastSendMs, secLast, winStart;
	unsigned sends, bad, pub, len;
	uint32_t winMax;
	bool d1, d5;
};
static char gPmwSer[1600];
static void pmWakeStep(volatile uint32_t *r, uint64_t dms, PmWake *p, unsigned seq)
{
	if (dms < p->nextMs) return;
	p->nextMs = dms + (dms < 10000 ? 250 : 1000);
	uint32_t st = gfxoffStatus(r);
	if (st != 2) p->bad++;
	bool send = false;
	if (!p->d1 && dms >= 1000) { p->d1 = true; send = true; }
	else if (!p->d5 && dms >= 5000) { p->d5 = true; send = true; }
	else if (st != 2 && dms > 5000) send = true;
	if (send && p->sends < 10 && (p->sends == 0 || dms >= p->lastSendMs + 1000)) {
		uint32_t pr = 0, p0 = 0, pms = 0;
		pmDisableGfxOff(r, &pr, &p0, &pms);
		p->sends++; p->lastSendMs = dms;
		gPmHookResp = pr;
		st = gfxoffStatus(r);
	}
	uint32_t g = 0, f = 0;
	bool haveClk = false;
	if (dms / 1000 != p->secLast) {
		p->secLast = dms / 1000;
		uint32_t rg = smuQuery(r, PM_MSG_GETGFXCLK, 0, &g);
		uint32_t rf = smuQuery(r, PM_MSG_GETFCLK, 0, &f);
		haveClk = rg && rf;
	}
	if (p->len + 40 < sizeof(gPmwSer) - 2 && p->len < 1300) {
		int o = haveClk ? snprintf(gPmwSer + p->len, sizeof(gPmwSer) - p->len, "%u:%u/%u/%u;", (unsigned)(dms / 100), st, g, f)
		                : snprintf(gPmwSer + p->len, sizeof(gPmwSer) - p->len, "%u:%u;", (unsigned)(dms / 100), st);
		if (o > 0) p->len += (unsigned)o;
	}
	// reloj bajo: ventana de 5 s desde +5 s
	if (dms >= 5000 && !gPmClkSent && !gPmClkNote) {
		if (!p->winStart) { p->winStart = dms; p->winMax = 0; }
		if (haveClk && g > p->winMax) p->winMax = g;
		if (dms - p->winStart >= 5000) {
			if (!gNoPmClk && p->winMax && gPm.gfxMax && p->winMax * 100 < gPm.gfxMax * 60) {
				if (!gPm.fwMax || gPm.gfxMax > gPm.fwMax + gPm.fwMax / 20) {
					gPmClkNote = 1;                       // unidades no inequivocas: solo se anota
				} else {
					uint32_t tgt = gPm.gfxMax < gPm.fwMax ? gPm.gfxMax : gPm.fwMax;   // nunca > GetMaxGfxclk
					uint32_t a = 0;
					gPmClkResp = smuQuery(r, PM_MSG_SETHARDMINGFX, tgt, &a);
					gPmClkVal = tgt; gPmClkSent = 1;
				}
			}
			p->winStart = dms; p->winMax = 0;
		}
	}
	static const unsigned th[4] = { 3, 10, 30, 60 };
	if (p->pub < 4 && dms >= (uint64_t)th[p->pub] * 1000) {
		p->pub++;
		char *b = gWakeDiff;
		int o = snprintf(b, sizeof(gWakeDiff), "w=%u hook=%x/%u>%u/%ums sends=%u bad=%u clk=%u/%u/%x note=%u boot=%u fw=%u|",
		                 seq, gPmHookResp, gPmHookSt0, gPmHookSt1, gPmHookMs, p->sends, p->bad,
		                 gPmClkSent, gPmClkVal, gPmClkResp, gPmClkNote, gPm.gfxMax, gPm.fwMax);
		if (o > 0 && (size_t)o < sizeof(gWakeDiff)) snprintf(b + o, sizeof(gWakeDiff) - (size_t)o, "%s", gPmwSer);
		wakeNv("renoirlab-pmw", b, sizeof(gWakeDiff));
	}
}

// v59: CP_INT_CNTL tras S3. En +1,2,3,5,8,12,20,30,45,60 s lee los 11 registros (solo si gcReadable y !gSleeping).
// Con foto buena valida: lost = good & ~now & CP_ENABLE_MASK; si lost != 0 y t >= 2 s, escribe now|lost en ESE
// registro (nunca apaga bits ni toca otros), relee y cuenta; <=5 escrituras por registro y despertar.
// -rceNoCpInt: solo mide. Serie compacta t:reg=valor[!perdidos][>reescrito];... ("ok" si todo igual a good).
struct CpInt { unsigned idx, skip, fix, fixOk, writes[11], len; bool pub12, pub60; };
static char gCpSer[1500];
static const unsigned kCpT[10] = { 1, 2, 3, 5, 8, 12, 20, 30, 45, 60 };
static void cpIntStep(volatile uint32_t *r, uint64_t dms, unsigned seq, CpInt *c)
{
	if (c->idx < 10 && dms >= (uint64_t)kCpT[c->idx] * 1000) {
		unsigned t = kCpT[c->idx++];
		auto ap = [&](const char *fmt, unsigned a, unsigned b, unsigned d, unsigned e) {
			if (c->len + 40 < sizeof(gCpSer)) {
				int o = snprintf(gCpSer + c->len, sizeof(gCpSer) - c->len, fmt, a, b, d, e);
				if (o > 0) c->len += (unsigned)o;
			}
		};
		ap("%u:", t, 0, 0, 0);
		if (gSleeping) repSite(RP_S_CP);
		if (gSleeping || !gcReadable(r)) { c->skip++; ap("skip;", 0, 0, 0, 0); }
		else {
			unsigned shown = 0;
			for (unsigned i = 0; i < 11; i++) {
				uint32_t now = r[kCpRegs[i]];
				if (now == 0xffffffffu) { ap("%x=X ", kCpRegs[i] & 0xff, 0, 0, 0); shown++; continue; }
				bool gv = (gCpGoodMask >> i) & 1;
				uint32_t lost = gv ? (gCpGood[i] & ~now & CP_ENABLE_MASK) : 0;
				if (!gv || now != gCpGood[i]) {
					ap("%x=%x", kCpRegs[i] & 0xff, now, 0, 0);
					if (lost) ap("!%x", lost, 0, 0, 0);
					shown++;
				}
				if (lost && dms >= 2000 && !gNoCpInt && !gNoWakeFix && c->writes[i] < 5) {
					r[kCpRegs[i]] = now | lost;
					c->writes[i]++; c->fix++;
					uint32_t re = r[kCpRegs[i]];
					if ((re & lost) == lost) c->fixOk++;
					ap(">%x", re, 0, 0, 0);
				}
				if (!gv || now != gCpGood[i]) ap(" ", 0, 0, 0, 0);
			}
			if (!shown) ap("ok", 0, 0, 0, 0);
			ap(";", 0, 0, 0, 0);
		}
	}
	bool p12 = !c->pub12 && c->idx > 5, p60 = !c->pub60 && c->idx >= 10;
	if (p12 || p60) {
		if (p12) c->pub12 = true;
		if (p60) c->pub60 = true;
		char *b = gWakeDiff;
		int o = snprintf(b, sizeof(gWakeDiff), "w=%u good=", seq);
		for (unsigned i = 0; i < 11 && o > 0; i++)
			o += snprintf(b + o, sizeof(gWakeDiff) - (size_t)o, ((gCpGoodMask >> i) & 1) ? "%x." : "-.", gCpGood[i]);
		if (o > 0)
			o += snprintf(b + o, sizeof(gWakeDiff) - (size_t)o, " fix=%u/%u skip=%u nocp=%u|%s", c->fix, c->fixOk, c->skip,
			              gNoCpInt ? 1 : 0, gCpSer);
		wakeNv("renoirlab-cp", b, sizeof(gWakeDiff));
	}
}
// v60: muestreo cada 100 ms (solo lectura de memoria del driver). Por canal con trabajo pendiente:
//   miss = el sello en memoria ya avanzo y el driver lleva 2 muestras seguidas sin leerlo (aviso perdido)
//   coh  = el sello cambia tras clflush (la CPU leia una copia vieja: fallo de coherencia)
// held = canal de hardware vacio y cola software con trabajo sin soltar 2 muestras seguidas.
// Colas: sched+0x68, 128 x 0x50 {+8 activa, +0x10 escritos, +0x14 soltados, +0x28 canal}; canal: +0x68 leidos, +0x6c enviados.
struct TsWake { uint32_t last[32]; bool pend[32], held; uint32_t adv0, held0, smp0; TsCnt c0[32]; };
static TsWake gTsW;
static void tsBegin(void)
{
	memset(&gTsW, 0, sizeof(gTsW));
	for (unsigned i = 0; i < 32; i++) {
		gTsW.c0[i].cb = gTs[i].cb; gTsW.c0[i].same = gTs[i].same; gTsW.c0[i].stale = gTs[i].stale;
		gTsW.c0[i].irqG = gTs[i].irqG; gTsW.c0[i].totG = gTs[i].totG; gTsW.c0[i].miss = gTs[i].miss; gTsW.c0[i].coh = gTs[i].coh;
	}
	gTsW.adv0 = gTsAdv; gTsW.held0 = gTsHeld; gTsW.smp0 = gTsSmp;
	gTsLatMaxUs = 0;
}
static void tsSample(void)
{
	if (!gNoTsProbe && gSleeping) repSite(RP_S_TS);
	if (gNoTsProbe || gSleeping) return;
	gTsSmp++;
	for (unsigned i = 0; i < 32; i++) {
		volatile uint8_t *c = (volatile uint8_t *)gTsCh[i];
		if (!c) continue;
		const volatile uint32_t *mem = *(const volatile uint32_t *volatile *)(c + 0xc0);
		uint32_t sent = *(volatile uint32_t *)(c + 0x80), rd = *(volatile uint32_t *)(c + 0x84);
		if (!mem || sent == rd) { gTsW.pend[i] = false; continue; }
		uint32_t v = *mem;
		if (v == rd) {
			__asm__ volatile("mfence\n clflush (%0)\n mfence" : : "r"(mem) : "memory");
			uint32_t v2 = *mem;
			if (v2 != v && *(volatile uint32_t *)(c + 0x84) == rd) gTs[i].coh++;
			gTsW.pend[i] = false;
		} else {
			if (gTsW.pend[i] && gTsW.last[i] == rd) gTs[i].miss++;
			gTsW.pend[i] = true;
		}
		gTsW.last[i] = rd;
	}
	volatile uint8_t *s = (volatile uint8_t *)gTsSched;
	volatile uint8_t *q = s ? *(volatile uint8_t *volatile *)(s + 0x68) : nullptr;
	bool held = false;
	for (unsigned k = 0; q && k < 128 && !held; k++) {
		volatile uint8_t *e = q + k * 0x50;
		if (!*(volatile uint64_t *)(e + 8)) continue;
		volatile uint8_t *h = *(volatile uint8_t *volatile *)(e + 0x28);
		if (!h || *(volatile uint32_t *)(e + 0x10) == *(volatile uint32_t *)(e + 0x14)) continue;
		if (*(volatile uint32_t *)(h + 0x68) == *(volatile uint32_t *)(h + 0x6c)) held = true;
	}
	if (held && gTsW.held) gTsHeld++;
	gTsW.held = held;
}
// Formato: idx:avisos/sin-pendiente/sello-viejo/avance-por-aviso/avance-total/miss/coh (desde tsBegin)
static char gTsBuf[2600];
static void tsPublish(const char *key, const char *nv, unsigned seq)
{
	char *b = gTsBuf;
	size_t sz = sizeof(gTsBuf), o = 0;
	volatile uint8_t *s = (volatile uint8_t *)gTsSched, *hw = (volatile uint8_t *)gHwSelf;
	uint64_t ns = 0;
	if (s) {
		uint64_t any = *(volatile uint64_t *)(s + 0x98), irq = *(volatile uint64_t *)(s + 0x90);
		if (any > irq) absolutetime_to_nanoseconds(any - irq, &ns);
	}
	o = (size_t)snprintf(b, sz, "b=%x w=%u t=%u adv=%u lat=%uus held=%u/%u pau=%x en=%x gap=%ums|", gBootTag, seq, (unsigned)uptimeSeconds(), gTsAdv - gTsW.adv0,
	                     gTsLatMaxUs, gTsHeld - gTsW.held0, gTsSmp - gTsW.smp0, s ? s[0x70] : 0xff, hw ? hw[0x319] : 0xff,
	                     (unsigned)(ns / 1000000ULL));
	for (unsigned i = 0; i < 32 && o + 90 < sz; i++) {
		const TsCnt &z = gTsW.c0[i];
		if (gTs[i].cb == z.cb && gTs[i].totG == z.totG && gTs[i].miss == z.miss && gTs[i].coh == z.coh) continue;
		o += (size_t)snprintf(b + o, sz - o, "%u:%u/%u/%u/%u/%u/%u/%u;", i, gTs[i].cb - z.cb, gTs[i].same - z.same,
		                      gTs[i].stale - z.stale, gTs[i].irqG - z.irqG, gTs[i].totG - z.totG, gTs[i].miss - z.miss, gTs[i].coh - z.coh);
	}
	wakeReg(key, b);
	if (nv) wakeNv(nv, b, sz);
}
// v61: hilo propio, independiente de wakeBurst y de la NVRAM (en v60 dejo de escribirse tras `det`).
// Registro: RenoirWakeTs cada 2 s (acumulado desde el despertar). NVRAM: una sola vez, al final, por si bloquea.
static volatile int gTsBusy;
static void tsThread(void *arg, wait_result_t)
{
	unsigned seq = (unsigned)(uintptr_t)arg;
	uint64_t t0 = wakeMs(), next = 2000;
	while (!gSleeping && gWakeSeq == seq) {
		uint64_t dms = wakeMs() - t0;
		tsSample();
		if (dms >= next) { next += 2000; tsPublish("RenoirWakeTs", nullptr, seq); }
		if (dms >= 70000) break;
		IOSleep(100);
	}
	if (gSleeping) repSite(RP_S_TSW);
	if (!gSleeping && gWakeSeq == seq) tsPublish("RenoirWakeTsFin", "renoirlab-ts70", seq);
	__sync_lock_release(&gTsBusy);
}
static void tsWakeStart(unsigned seq)
{
	if (gNoTsProbe || __sync_lock_test_and_set(&gTsBusy, 1)) return;
	tsBegin();
	thread_t th = nullptr;
	if (kernel_thread_start(&tsThread, (void *)(uintptr_t)seq, &th) == KERN_SUCCESS) thread_deallocate(th);
	else __sync_lock_release(&gTsBusy);
}
// Referencia sana: avisos/avances acumulados desde el arranque (base 0); miss/coh/held, de 10 s de muestreo.
static void tsBootSample(void)
{
	if (gNoTsProbe || __sync_lock_test_and_set(&gTsBusy, 1)) return;
	memset(&gTsW, 0, sizeof(gTsW));
	tsPublish("RenoirWakeTsBootA", nullptr, 0);
	if (gSleeping) repSite(RP_S_TSB);
	for (unsigned i = 0; i < 100 && !gSleeping; i++) { tsSample(); IOSleep(100); }
	if (!gSleeping) tsPublish("RenoirWakeTsBootB", "renoirlab-ts0", 0);
	__sync_lock_release(&gTsBusy);
}
// v56 EXPERIMENTO (+12 s): para cada handle con state 1 (ultimo, o en la foto buena) llama al setInterruptState
// ORIGINAL con 0 y luego 1, sin tocar los refcounts de Apple. Hilo propio para no bloquear la vigilancia si el
// lock del acelerador (accel+0x1a38) esta tomado. Una vez por despertar; corta si empieza otra suspension.
static void irqRearmThread(void *, wait_result_t)
{
	void *self = gAccelSelf;
	gRearmGpBefore = gIhGp;
	gRearmN = 0;
	if (!self) return;
	if (gSleeping) repSite(RP_S_IRQ);
	for (unsigned i = 0; i < 32 && !gSleeping; i++) {
		void *h = gSiH[i];
		if (!h || !(gSiState[i] == 1 || gSiGood[i] == 1)) continue;
		unsigned k = gRearmN;
		gRearmH[k] = (uint32_t)(uintptr_t)h;
		gRearmR0[k] = rceSetIntOrig(self, h, 0);
		gRearmR1[k] = rceSetIntOrig(self, h, 1);
		gRearmN = k + 1;
	}
	gRearmGpAfter = gIhGp;
}
// Rafaga posterior al despertar: s=sleeping, f=0xffffffff, n=nuevo despertar, t=tiempo (75 s).
// v55: fotos a +3 s/+20 s (diferencias contra la foto buena), muestreo del IH +1..+5 s, rearme del IH
// (re-escribe RPTR con su mismo valor) y restauracion MSI si el enable paso de 1 a 0.
static void wakeBurst(volatile uint32_t *r, unsigned seq)
{
	gSleeping = 0;
	uint64_t t0 = wakeMs();
	unsigned rew = 0, stage = 0, nsmp = 0;
	bool ph3 = false, ph20 = false, ihPub = false, msiDone = false, kickPend = false, phdx = false, ph25 = false;
	uint64_t nextSmp = 1000, lastKick = 0, lastGpMs = 0;
	uint32_t lastGp = gIhGp, kickGp = 0, pRp = 0xdeadbeef, pWp = 0, pGp = 0, pSr = 0;
	static const char *const rkeys[3] = { "RenoirWake2", "RenoirWake10", "RenoirWake30" };
	static const char *const ks[3] = { "2s", "10s", "30s" };
	static const int modes[3] = { 0, 2, 0 };
	static const unsigned at[3] = { 2, 10, 30 };
	gWakeIhS[0] = 0;
	gRearmStarted = 0;
	PmWake pmw;
	memset(&pmw, 0, sizeof(pmw));
	CpInt cpi;
	memset(&cpi, 0, sizeof(cpi));
	gCpSer[0] = 0;
	tsWakeStart(seq);                      // v61: antes de `det`, para no depender de la NVRAM
	bool ph60 = false;
	gPmwSer[0] = 0;
	const bool pmOn = !gNoPmWake && gBar5Len > PM_GFXOFF_REG + 1;
	if (!wakePublish(r, seq, "RenoirWake0", 1, "det", rew)) { wakeEnd(seq, 'f'); return; }
	for (;;) {
		if (gSleeping) repSite(RP_S_WK);
		if (gSleeping) { wakeEnd(seq, 's'); return; }
		if (gWakeSeq != seq) { wakeEnd(seq, 'n'); return; }
		uint64_t dms = wakeMs() - t0;
		if (dms >= 75000) { wakeEnd(seq, 't'); return; }
		if (r[0x1285] == 0xffffffff) { wakeEnd(seq, 'f'); return; }
		if (pmOn) pmWakeStep(r, dms, &pmw, seq);
		cpIntStep(r, dms, seq, &cpi);
		if (gAgpTop) rew += agpApply(r, gAgpTop, gAgpBot);
		tareaInterrupciones(r);
		uint32_t gp = gIhGp;
		if (gp != lastGp) { lastGp = gp; lastGpMs = dms; if (kickPend && gp != kickGp) { gIhKickOk++; kickPend = false; } }
		// muestreo del IH (+1..+5 s, cada 100 ms): solo se anotan las muestras en que algo cambio
		if (dms >= nextSmp && dms <= 5000) {
			nextSmp += 100;
			uint32_t rp = r[0x1123], wp = r[0x1124], sr = gIhSr;
			if ((rp != pRp || wp != pWp || gp != pGp || sr != pSr) && nsmp < 40) {
				size_t o = strlen(gWakeIhS);
				if (o + 40 < sizeof(gWakeIhS))
					snprintf(gWakeIhS + o, sizeof(gWakeIhS) - o, "%u:%x/%x/%u/%u;", (unsigned)dms, rp, wp, gp, sr);
				nsmp++; pRp = rp; pWp = wp; pGp = gp; pSr = sr;
			}
		}
		if (!ihPub && dms > 5000) { ihPub = true; wakeReg("RenoirWakeIh", gWakeIhS[0] ? gWakeIhS : "sin-muestras"); }
		if (!gNoIhKick && dms >= 1500) {
			// rearme: con RPTR != WPTR y sin progreso de gIhGp en 500 ms, RPTR := el MISMO valor (REARM re-emite MSI)
			uint32_t rp = r[0x1123], wp = r[0x1124];
			if (rp != wp && rp != 0xffffffff && dms - lastGpMs >= 500 && dms - lastKick >= 500) {
				lastKick = dms;
				r[0x1123] = rp;
				gIhKick++; gIhKickRp = rp; gIhKickWp = wp;
				kickGp = gp; kickPend = true;
			}
			// MSI: solo si el enable estaba a 1 en la foto buena y ahora esta a 0 (una vez por despertar)
			if (!msiDone && gSnapGoodOk && gMsiOff && (gGoodMsi[0] & 1) && gWakePci) {
				msiDone = true;
				if (!(gWakePci->configRead16(gMsiOff + 2) & 1)) {
					bool w64 = gGoodMsi[0] & 0x80;
					gWakePci->configWrite32(gMsiOff + 4, gGoodMsi[1]);
					if (w64) gWakePci->configWrite32(gMsiOff + 8, gGoodMsi[2]);
					gWakePci->configWrite16(gMsiOff + (w64 ? 12 : 8), (uint16_t)gGoodMsi[3]);
					gWakePci->configWrite16(gMsiOff + 2, (uint16_t)gGoodMsi[0]);
					gMsiFix++;
				}
			}
		}
		if (gSnapGoodOk && gWakePci && ((!ph3 && dms >= 3000) || (!ph20 && dms >= 20000))) {
			bool is3 = !ph3;
			if (is3) ph3 = true; else ph20 = true;
			snapRegs(r, gSnapNow);
			snapPci(gWakePci, gPciNow);
			snapDiff(gWakeDiff, sizeof(gWakeDiff));
			wakeReg(is3 ? "RenoirWakeDiff3" : "RenoirWakeDiff20", gWakeDiff);
			pciDiff(gWakePciDiff, sizeof(gWakePciDiff));
			wakeReg(is3 ? "RenoirWakePci3" : "RenoirWakePci20", gWakePciDiff);
		}
		if (!ph60 && dms >= 60000) {
			// v59: wi completo a +60 s: g, w25, cpg (client 0x14 en la foto buena), cpw60
			ph60 = true;
			char *wi = gWakeDiff;
			size_t sz = sizeof(gWakeDiff), o = 0;
			ihRingCp(r, &gHcpNow);
			histStr(wi, sz, &o, "g", &gHgood);
			histStr(wi, sz, &o, " w25", &gHnew);
			histStr(wi, sz, &o, " cpg", &gHcpGood);
			histStr(wi, sz, &o, " cpw60", &gHcpNow);
			wakeNv("renoirlab-wi", wi, sz);
		}
		if (stage < 3 && dms >= (uint64_t)at[stage] * 1000) {
			unsigned k = stage++;
			if (!wakePublish(r, seq, rkeys[k], modes[k], ks[k], rew)) { wakeEnd(seq, 'f'); return; }
		}
		// v57 +8 s: diff del bloque DCN (solo lectura) contra la foto buena
		if (!phdx && dms >= 8000) {
			phdx = true;
			snapDcn(r, gDcnNow);
			if (gSnapGoodOk) dcnDiff(gWakeDiff, sizeof(gWakeDiff));
			else snprintf(gWakeDiff, sizeof(gWakeDiff), "sin-foto-buena");
			wakeNv("renoirlab-dx", gWakeDiff, sizeof(gWakeDiff));
		}
		// v56 +12 s: rearme de las fuentes (una vez por despertar, tras guardar lo anterior)
		if (gIrqRearm && !gRearmStarted && dms >= 12000 && gSleeping) repSite(RP_S_WKR);
		if (gIrqRearm && !gRearmStarted && dms >= 12000 && !gSleeping) {
			gRearmStarted = 1;
			thread_t th = nullptr;
			if (kernel_thread_start(&irqRearmThread, nullptr, &th) == KERN_SUCCESS) thread_deallocate(th);
		}
		// +25 s: wi corto = histogramas bueno y actual (IV por client.src*n); con el rearme opt-in, su resultado
		if (!ph25 && dms >= 25000) {
			ph25 = true;
			char *wi = gWakeDiff;
			size_t sz = sizeof(gWakeDiff), o = 0;
			ihRingHist(r, false, &gHnew);
			histStr(wi, sz, &o, "g", &gHgood);
			histStr(wi, sz, &o, " w25", &gHnew);
			if (gRearmStarted)
				o += (size_t)snprintf(wi + o, sz - o, " rearm=%u gp=%u>%u", gRearmN, gRearmGpBefore, gIhGp);
			wakeNv("renoirlab-wi", wi, sz);
		}
		IOSleep(5);
	}
}
// v54: entre la reactivacion del IH y el rceEngPwr (hasta 10 s) reponer ya la ventana AGP cada 5 ms.
static void wakePoll(volatile uint32_t *r, unsigned seen)
{
	uint64_t t0 = uptimeSeconds();
	if (gSleeping) repSite(RP_S_WP);
	while (!gSleeping && gWakeSeq == seen && uptimeSeconds() - t0 < 10) {
		if (r[0x1285] == 0xffffffff) return;
		if (gAgpTop) agpApply(r, gAgpTop, gAgpBot);
		tareaInterrupciones(r);
		IOSleep(5);
	}
}
// Vigilancia: duerme 20 ms y SOLO mira gWakeSeq/gWakePoll (memoria); sin MMIO mientras no haya despertar.
static void wakeWatch(volatile uint32_t *r)
{
	if (gNoWakeFix) return;
	clock_sec_t secs = 0; clock_usec_t us = 0;
	clock_get_calendar_microtime(&secs, &us);
	gBootTag = (uint32_t)secs;
	gWakePci = OSDynamicCast(IOPCIDevice, findIgpu());
	IOService *pm = (IOService *)IOService::getPMRootDomain();
	if (pm) {
		IONotifier *n = pm->registerInterest(gIOGeneralInterest, (IOServiceInterestHandler)&wakeSleepCb, nullptr, nullptr);
		(void)n;
	}
	wakeGoodPhoto(r);
	uint32_t seen = gWakeSeq;
	pmBootSample(r);                       // v58: 5 s de lectura del SMU en boot (no tapa un despertar: seen ya capturado)
	tsBootSample();                        // v60: 10 s de referencia sana (solo lectura)
	for (;;) {
		IOSleep(20);
		if (gWakePoll) { gWakePoll = 0; wakePoll(r, seen); }
		if (gWakeSeq == seen) continue;
		seen = gWakeSeq;
		wakeBurst(r, seen);
	}
}
static void agpFixThread(void *, wait_result_t)
{
	IOMemoryMap *map = nullptr;
	while (!map && uptimeSeconds() < 75) {
		IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, findIgpu());
		if (pci) map = pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress5);
		if (!map) IOSleep(100);
	}
	if (!map || map->getLength() < 0x1A834 * 4) { accMark("agp:nomap"); if (map) map->release(); return; }
	volatile uint32_t *r = (volatile uint32_t *)(uintptr_t)map->getVirtualAddress();
	gBar5Len = map->getLength() / 4;
	gBar5 = r;   // 10:50: kept mapped for the SDMA reset hook (map intentionally not released)
	unsigned applied[2] = { 0, 0 }, firstT[2] = { 0, 0 };
	uint32_t bot = 0, top = 0;
	char m[160];
	{
		uint32_t fo = r[0x1A817], fb = r[0x1A82c] & 0xffffff, ft = r[0x1A82d] & 0xffffff;
		if (fo && ft >= fb) { gVramSize = (uint64_t)(ft - fb + 1) << 24; gVramPhys = (uint64_t)fo << 24; }
		// v50 (UMA): el tamano real del carve-out del firmware pasa a ser la VRAM que ve el driver
		// (si el BIOS reserva mas de 512 MB). -rceVramMB manda sobre esto.
		if (gVramSize && !gVramForceMB && gVramSize != gVramPropApplied) {
			gVramPropApplied = gVramSize;
			IOService *ig = findIgpu();
			if (ig) applyVramProps(ig, gVramSize);
		}
		char v[64]; snprintf(v, sizeof(v), "vram:%llx+%llx", (unsigned long long)gVramPhys, (unsigned long long)gVramSize);
		accMark(v);
	}
	{
		char s[32]; snprintf(s, sizeof(s), "strap:34c4=%x", (unsigned)gBar5[0xD31]);
		accMark(s);
	}
	{
		char s[32]; snprintf(s, sizeof(s), "strap:34bc=%x", (unsigned)gBar5[0xD2F]);
		accMark(s);
	}
	snprintf(m, sizeof(m), "agp:pre mm=%x/%x/%x/%x gc=%x/%x/%x/%x",
	         r[0x1A82e], r[0x1A82f], r[0x1A830], r[0x1A831], r[0x2982], r[0x2983], r[0x2984], r[0x2985]);
	accMark(m);
	while (uptimeSeconds() < 75) {
		if (!top) {
			uint64_t base = ((uint64_t)(r[0x1122] & 0xff) << 40) | ((uint64_t)r[0x1121] << 8);
			uint64_t wa = ((uint64_t)(r[0x1125] & 0xffff) << 32) | (r[0x1126] & ~3u);
			if (base && base < 0xf400000000ULL) {
				uint64_t lo = base, hi = base + 0x40000;   // ring is at most 256 KB
				if (wa && wa < 0xf400000000ULL) { if (wa < lo) lo = wa; if (wa > hi) hi = wa; }
				// 08:36: AGP translates phys = addr - AGP_BOT + AGP_BASE, so a window starting at BOT=0x2e
				// (boot 08:26) sent the IH entry to 0x2f25000 instead of 0x30f25000 (CPU saw an all-zero
				// entry). Keep it 1:1 from 0 up to the IH granules (all RAM, below the MMIO holes).
				(void)lo; bot = 0; top = (uint32_t)(hi >> 24);
				snprintf(m, sizeof(m), "agp:ih base=%llx wa=%llx cntl=%x win=%x-%x t=%u", (unsigned long long)base,
				         (unsigned long long)wa, r[0x1120], bot, top, (unsigned)uptimeSeconds());
				accMark(m);
			}
		}
		gAgpBot = bot; gAgpTop = top;
		unsigned hm = 0;
		agpApply(r, top, bot, &hm);
		for (unsigned h = 0; h < 2; h++)
			if ((hm >> h) & 1) { if (!applied[h]++) firstT[h] = (unsigned)uptimeSeconds(); }
		IOSleep(5);
	}
	snprintf(m, sizeof(m), "agp:mm=%u@%u gc=%u@%u now mm=%x/%x/%x gc=%x/%x/%x", applied[0], firstT[0],
	         applied[1], firstT[1], r[0x1A82e], r[0x1A82f], r[0x1A831], r[0x2982], r[0x2983], r[0x2985]);
	accMark(m);
	wakeWatch(r);
}
// GPU VM hub snapshot (2026-12-08 18:55). Offsets: renoir_ip_offset.h MMHUB_BASE seg0 0x1A000,
// GC_BASE seg0 0x2000 seg1 0xA000; mmhub_1_0_offset.h: FB_OFFSET 0x817, FB_LOCATION_BASE/TOP
// 0x82c/0x82d, AGP 0x82e-0x830, SYSTEM_APERTURE 0x831/0x832, MX_L1_TLB_CNTL 0x833, CONTEXT0_CNTL 0x6c0,
// CONTEXT0 PT base/start/end 0x72b/0x74b/0x76b (+1 hi), L2 0x680.. (fault status 0x68b, addr 0x68c).
// GFXHUB offsets not verified: dump GC 0x2900..0x29ff and 0xA800..0xA8ff (nonzero only) and find
// FB_LOCATION by value (FB 0xf400000000..0xf41fffffff -> 0xf400/0xf41f). Format addr=val.
static char gHubDump[3000];
static void dumpHubRegs(void)
{
	if (gNoRegDump) { snprintf(gHubDump, sizeof(gHubDump), "off"); return; }
	IOPCIDevice *pci = OSDynamicCast(IOPCIDevice, findIgpu());
	IOMemoryMap *map = pci ? pci->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress5) : nullptr;
	if (!map) { snprintf(gHubDump, sizeof(gHubDump), "nomap"); return; }
	const volatile uint32_t *r = (const volatile uint32_t *)(uintptr_t)map->getVirtualAddress();
	size_t len = map->getLength(), o = 0;
	static const uint32_t ranges[][2] = {
		// 09:20: all 16 VM contexts (boot 09:15: SDMA page faults in VMID1, MMHUB status 0x100121 addr
		// 0x400200): CONTEXT0..15_CNTL 0x6c0.., PAGE_TABLE_BASE lo/hi 0x72b+2n, START 0x74b+2n, END 0x76b+2n
		// (mmhub_1_0_offset.h layout, ctx0 values already confirmed). GC 0xA800 range dropped (known).
		{ 0x1A680, 0x1A690 }, { 0x1A6c0, 0x1A6d0 }, { 0x1A72b, 0x1A78b }, { 0x1A817, 0x1A81a },
		{ 0x1A82c, 0x1A834 }, { 0x2900, 0x2a00 },
		{ 0x1120, 0x112a }, { 0x1160, 0x1164 }, { 0x118c, 0x118d },
		{ 0x1175, 0x117c }, { 0x122c, 0x122d }, { 0xE11, 0xE13 },
	};
	// Ficha 0005: fixed CP/VM probe. Printed first (before the ~3000-byte scan below can truncate it) and
	// always, zero included: an ACK in 0 or a VM context base in 0 is the datum. BAR5 dwords = GC SEG0
	// 0x2000 / SEG1 0xa000 (vega10_ip_offset.h:843-844) + gc_9_0_offset.h offsets. Sources in FUENTES.md.
	static const uint32_t gcxIdx[12] = {
		0x21a0, // CP_STAT (0x01a0)
		0x21c0, // CP_RB0_RPTR (0x01c0)
		0x3054, // CP_RB0_WPTR (0x1054)
		0xc0cc, // CP_IB1_BASE_LO (SEG1 0x20cc)
		0xc0cd, // CP_IB1_BASE_HI (SEG1 0x20cd)
		0xc0ce, // CP_IB1_BUFSZ (SEG1 0x20ce)
		0x284b, // VM_L2_PROTECTION_FAULT_STATUS (0x084b)
		0x284c, // VM_L2_PROTECTION_FAULT_ADDR_LO32 (0x084c)
		0x284d, // VM_L2_PROTECTION_FAULT_ADDR_HI32 (0x084d)
		0x2903, // VM_CONTEXT12_PAGE_TABLE_BASE_ADDR_LO32 (0x0903)
		0x2904, // VM_CONTEXT12_PAGE_TABLE_BASE_ADDR_HI32 (0x0904)
		0x28bb, // VM_INVALIDATE_ENG6_ACK (0x08bb)
	};
	o += snprintf(gHubDump + o, sizeof(gHubDump) - o, "gcx:");
	for (unsigned q = 0; q < sizeof(gcxIdx) / sizeof(gcxIdx[0]); q++) {
		uint32_t i = gcxIdx[q];
		if ((size_t)i * 4 + 4 > len) break;
		o += snprintf(gHubDump + o, sizeof(gHubDump) - o, "%x=%x,", i, r[i]);
	}
	o += snprintf(gHubDump + o, sizeof(gHubDump) - o, " mm:");
	for (unsigned k = 0; k < sizeof(ranges) / sizeof(ranges[0]); k++) {
		if (k == 5) o += snprintf(gHubDump + o, sizeof(gHubDump) - o, " gc:");
		if (k == 6) o += snprintf(gHubDump + o, sizeof(gHubDump) - o, " ih:");
		for (uint32_t i = ranges[k][0]; i < ranges[k][1] && o < sizeof(gHubDump) - 24; i++) {
			if ((size_t)i * 4 + 4 > len) break;
			uint32_t v = r[i];
			if (v && v != 0xffffffff) o += snprintf(gHubDump + o, sizeof(gHubDump) - o, "%x=%x,", i, v);
		}
	}
	map->release();
}
static void dumpAndPanic(const char *why)
{
	dumpSdmaRegs();
	dumpHubRegs();
	dumpIhClients();
	if (gBar5) dcnIrqSnapshot(gBar5);
	static char ctxPrefix[CTX_LOG_SIZE + 1200];
	ctxPrefix[0] = 0;
	if (gCtxProbe) {
		char mp[1000];
		ctxMpfixSnapshot(mp, sizeof(mp));
		snprintf(ctxPrefix, sizeof(ctxPrefix), "ctxprobe full=%u len=%u: %s | mpfix: %s | ",
		         gCtxFull ? 1u : 0u, (unsigned)gCtxLogLen,
		         gCtxLogLen ? gCtxLog : "(empty)", mp);
	}
	char t5b[256];
	t5Format(t5b, sizeof(t5b));
	panic("renoirlab-dump %s t=%llu | %sdcn: %s | clients: %s | irq: %s | stall: %s | tl: %s | acc: %s | ih: %s | %s | exp: %s | hub: %s | sdma: %s | eng: %s | mmap: %s | status: %s",
	      why, (unsigned long long)uptimeSeconds(), ctxPrefix, gDcn, gIhClients, gIrqHist, gStall, gTimeline, gAccLog, gIhRing, t5b, gSdmaExp, gHubDump, gRegDump, gEngLog, gMmap, gStatus);
}
static void panicWatchdog(void *, wait_result_t)
{
	while (uptimeSeconds() + 1 < gPanicAt) IOSleep(500);
	dumpAndPanic("watchdog");
}

// -rceDumpAt=N (diagnóstico): a los N segundos hace panic con un resumen compacto del
// estado (x5/x6, fbOffset y cola del acc log). Sirve cuando la consola deja de dibujar
// (p.ej. al entrar WindowServer) o para fotografiar el estado tardío del boot.
static uint32_t gDumpAt;
// Ficha 0020 (a): con -rceDumpNoPanic el dump de rceDumpAt no paniquea; publica el mismo
// resumen (con t5: vía t5Format) en renoirlab-state (y renoirlab-state2 si no cabe) y el hilo termina.
static bool gDumpNoPanic;
static void dumpStatePanic(void *, wait_result_t)
{
	while (uptimeSeconds() + 1 < gDumpAt) IOSleep(500);
	const char *tail = gAccLog;
	size_t n = gAccLogLen;
	if (n > 3000) tail = gAccLog + (n - 3000);
	uint32_t gcfo = 0, mmfo = 0, fbl = 0, fbt = 0;
	if (gBar5) {
		gcfo = gBar5[0x296B] & 0xffffff;    // GC MC_VM_FB_OFFSET
		mmfo = gBar5[0x1A817] & 0xffffff;   // MMHUB FB_OFFSET
		fbl  = gBar5[0x1A82c] & 0xffffff;   // FB_LOCATION_BASE
		fbt  = gBar5[0x1A82d] & 0xffffff;   // FB_LOCATION_TOP
	}
	if (gBar5) dcnIrqSnapshot(gBar5);        // refresh gDcn (ie= count, per-OTG gs/dest)
	// Performance gauge: a fixed integer workload measured with mach_absolute_time. The number
	// of milliseconds it takes is a CPU-speed/load proxy that can be compared between boots
	// (and against the 4.0M-iteration reference of a healthy boot).
	uint64_t g0 = mach_absolute_time();
	volatile uint64_t acc = 0;
	for (uint64_t i = 0; i < 4000000ULL; i++) acc += i * 3ULL + 1ULL;
	uint64_t g1 = mach_absolute_time();
	uint32_t gaugeMs = (uint32_t)((g1 - g0) / 1000000ULL);
	static char tlBuf[1400];
	rceTlRender(tlBuf, sizeof(tlBuf));
	static char glpBuf[1200];
	const char *glTail = gGlLog;
	size_t gn = gGlLogLen;
	if (gn > 1000) glTail = gGlLog + (gn - 1000);
	snprintf(glpBuf, sizeof(glpBuf), "%s|%s", gGlProbeInfo[0] ? gGlProbeInfo : "-", glTail);
	static char body[16384];
	snprintf(body, sizeof(body),
	      "x5b=%llx fb=%llx vphys=%llx vsz=%llx "
	      "gcfo=%x mmfo=%x fbl=%x/%x dcn=[%s] clients=[%s] irq=[%s] disp=[%s] eng=[%s] patch=[%s] "
	      "sw=%u/%u/%u/seen=%u/%u/stale=%u/%u "
	      "vf=%u/%u/%u/%u/%u/%u txn=[%s] perf=[cpu=%ums proc=%u] %s "
	      "nb=[vbl=%u g=%ums/%ums n=%u vu=%u vs=%u o=%u] "
	      "nbev=[b0=%llx b8=%llx e0=%llx e8=%llx c8=%llx d0=%llx] "
	      "glp=[%s] marks=[%s]",
	      (unsigned long long)gX5Base, (unsigned long long)gFbImg,
	      (unsigned long long)gVramPhys, (unsigned long long)gVramSize,
	      gcfo, mmfo, fbl, fbt,
	      gDcn, gIhClients, gIrqHist,
	      gDisp, gEngLog, gPatchInfo[0] ? gPatchInfo : "-",
	      gSwBlank, gSwUpdate, gSwActive, gSwSeenBlank, gSwSeenUpdate, gSwStaleBlank, gSwStaleUpdate,
	      gVfUpd, gVfPte, gVfPde, gVfDec, gVfInv, gVfEarly,
	      gTxn[0] ? gTxn : "-",
	      gaugeMs,
	      countProcs(nullptr, 0),
	      tlBuf,
	      gNbCount[0], (unsigned)(gNbGapN ? gNbGapSum / gNbGapN : 0), gNbGapMax, gNbGapN,
	      gNbCount[1], gNbCount[2], gNbCount[3],
	      (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89B0) : 0),
	      (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89B8) : 0),
	      (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89E0) : 0),
	      (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89E8) : 0),
	      (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89C8) : 0),
	      (unsigned long long)(gFbObjV ? *(volatile uint64_t *)(gFbObjV + 0x89D0) : 0),
	      glpBuf,
	      tail);
	if (!gDumpNoPanic) {
		panic("renoirlab-state t=%llu %s", (unsigned long long)uptimeSeconds(), body);
		return;
	}
	// -rceDumpNoPanic: cabecera fresca b=/t= y t5: (t5Format); si no cabe en ~1800 se parte
	// en renoirlab-state / renoirlab-state2 con la misma cabecera; luego el hilo termina sin panic.
	char t5b[256];
	t5Format(t5b, sizeof(t5b));
	char hdr[48];
	snprintf(hdr, sizeof(hdr), "b=%x t=%llu ", (unsigned)gBootTag, (unsigned long long)uptimeSeconds());
	static char full[16384];
	snprintf(full, sizeof(full), "%s%s %s", hdr, body, t5b);
	size_t total = strlen(full);
	if (total <= 1800) {
		putNvramRaw("renoirlab-state", full);
		nvramForceSync("renoirlab-state");
	} else {
		static char p1[1801], p2[1801];
		memcpy(p1, full, 1800);
		p1[1800] = 0;
		putNvramRaw("renoirlab-state", p1);
		nvramForceSync("renoirlab-state");
		size_t hl = strlen(hdr);
		size_t cap2 = 1800 - hl - 3;   // deja sitio a la marca de truncado "..+"
		size_t rest = total - 1800;
		size_t take = rest > cap2 ? cap2 : rest;
		memcpy(p2, hdr, hl);
		memcpy(p2 + hl, full + 1800, take);
		size_t o = hl + take;
		if (rest > take) { p2[o++] = '.'; p2[o++] = '.'; p2[o++] = '+'; }
		p2[o] = 0;
		putNvramRaw("renoirlab-state2", p2);
		nvramForceSync("renoirlab-state2");
	}
	if (gPantOn) pantPublish();   // ficha 0020 (b): P1 renoirlab-pant / renoirlab-pant2
	if (gH6On) h6Publish();       // ficha 0031: renoirlab-h6
	if (gSwz0On) swz0Publish();   // ficha 0034: renoirlab-swz
}

// ficha 0036: hilo de la sonda -rceReposoProbe. Lee los contadores atomicos cada 250 ms y publica como maximo
// 1 linea/s (primera "armado"; despues solo con gSleeping==1 o transicion pendiente). Canal: kprintf("%s") y la
// clave NVRAM renoirlab-rep (primera de dormido, cada >= 5 s dormido, despierto). Solo este hilo formatea/publica.
static char gRepLine[768];
static uint64_t repTicksMs(uint64_t t)
{
	uint64_t ns = 0;
	absolutetime_to_nanoseconds(t, &ns);
	return ns / 1000000ULL;
}
static void reposoProbeThread(void *, wait_result_t)
{
	struct Cn { volatile uint32_t *c; volatile uint64_t *f; uint32_t prev; uint64_t last; };
	static Cn cn[11 + 4 + RP_S_N];
	static const char *const sid[RP_S_N] = { "ih", "tlb", "hdmi", "dsp1", "dsp2", "fix", "vbl", "txn1", "txn2", "pan",
		"ptx", "pdc", "pmb", "cp", "ts", "tsw", "tsb", "irq", "wk", "wkr", "wp" };
	for (unsigned i = 1; i <= 11; i++) { cn[i - 1].c = &gRepCntCf[i]; cn[i - 1].f = &gRepFirstCf[i]; }
	cn[11].c = &gRepCntCtxRep;       cn[11].f = &gRepFirstCtxRep;
	cn[12].c = &gRepCntCtxSleep;     cn[12].f = &gRepFirstCtxSleep;
	cn[13].c = &gRepCntGate;         cn[13].f = &gRepFirstGate;
	cn[14].c = &gRepCntGateSleep;    cn[14].f = &gRepFirstGateSleep;
	for (unsigned i = 0; i < RP_S_N; i++) { cn[15 + i].c = &gRepCntSite[i]; cn[15 + i].f = &gRepFirstSite[i]; }
	const unsigned N = 15 + RP_S_N;
	unsigned seq = 0;
	uint64_t lastLog = 0, lastNv = 0;
	int lastGs = 0;
	bool sawSleep = false, first = true, nvDormido = false;
	for (;;) {
		uint64_t now = wakeMs();
		int gs = gSleeping ? 1 : 0;
		for (unsigned i = 0; i < N; i++) {
			uint32_t c = __atomic_load_n(cn[i].c, __ATOMIC_RELAXED);
			if (c != cn[i].prev) { cn[i].prev = c; cn[i].last = now; }
		}
		if (gs) sawSleep = true;
		bool pend = (gs != lastGs);
		if (first || ((pend || gs) && now - lastLog >= 1000)) {
			const char *fase = first ? "armado" : (gs ? "dormido" : "despierto");
			uint64_t will = __atomic_load_n(&gRepWillTicks, __ATOMIC_RELAXED);
			size_t o = 0, cap = sizeof(gRepLine);
			#define RPAP(...) do { if (o < cap) { int w_ = snprintf(gRepLine + o, cap - o, __VA_ARGS__); if (w_ > 0) o += (size_t)w_; } } while (0)
			RPAP("RenoirEnable: reposo seq=%u fase=%s t=%llums gs=%d dt=%llums will=%llums", ++seq, fase,
			     (unsigned long long)now, gs, (unsigned long long)(lastLog ? now - lastLog : 0),
			     (unsigned long long)(will ? repTicksMs(will) : 0));
			RPAP(" ctx=%u ctxs=%u", (unsigned)cn[11].prev, (unsigned)cn[12].prev);
			for (unsigned i = 0; i < 11; i++) {
				uint64_t f = cn[i].prev ? repTicksMs(__atomic_load_n(cn[i].f, __ATOMIC_RELAXED)) : 0;
				RPAP(" r%u=%u@%llu..%llu", i + 1, (unsigned)cn[i].prev, (unsigned long long)f,
				     (unsigned long long)(cn[i].prev ? cn[i].last : 0));
			}
			for (unsigned i = 13; i < 15; i++) {
				uint64_t f = cn[i].prev ? repTicksMs(__atomic_load_n(cn[i].f, __ATOMIC_RELAXED)) : 0;
				RPAP(" %s=%u@%llu..%llu", i == 13 ? "gate" : "gsgate", (unsigned)cn[i].prev,
				     (unsigned long long)f, (unsigned long long)(cn[i].prev ? cn[i].last : 0));
			}
			RPAP(" sit=");
			bool any = false;
			for (unsigned i = 0; i < RP_S_N; i++) {
				Cn &x = cn[15 + i];
				if (!x.prev) continue;
				RPAP("%s%s:%u@%llu..%llu", any ? ";" : "", sid[i], (unsigned)x.prev,
				     (unsigned long long)repTicksMs(__atomic_load_n(x.f, __ATOMIC_RELAXED)), (unsigned long long)x.last);
				any = true;
			}
			if (!any) RPAP("-");
			#undef RPAP
			kprintf("%s", gRepLine);
			bool nv = false;
			if (gs) { if (!nvDormido || now - lastNv >= 5000) { nv = true; nvDormido = true; } }
			else if (!first && sawSleep) nv = true;
			if (nv) {
				lastNv = now;
				putNvramRaw("renoirlab-rep", gRepLine);
				nvramForceSync("renoirlab-rep");
			}
			lastLog = wakeMs();
			lastGs = gs;
			first = false;
		}
		IOSleep(250);
	}
}
static void startReposoProbe(void)
{
	thread_t th = nullptr;
	if (kernel_thread_start(&reposoProbeThread, nullptr, &th) == KERN_SUCCESS)
		thread_deallocate(th);
}

// Ficha 0064: UUID del kernel de macOS 26.7.3 (25G342); en xnu es char kernel_uuid_string[37]
// (fuentes-publicas/xnu/osfmk/kern/debug.c:365). Valor: apple/kernel-kdk-26.7.3, dwarfdump --uuid.
extern "C" char kernel_uuid_string[];
static const char kKernelUuid25G342[] = "28267FD5-3E1E-3686-8A1C-E73E2466FCFB";
static bool gOtraVersion;

extern "C" kern_return_t RenoirEnable_kern_start(kmod_info_t *, void *)
{
	gSmuLock = IOLockAlloc();
	gInvTlbLock = IOLockAlloc();
	gMatchOff = bootArg("-rceNoMatch");
	gPropsOff = bootArg("-rcePropsOff");
	gCopies = bootArg("-rceCopies");
	gMatchNow = bootArg("-rceMatchNow");
	gPatchOff = bootArg("-rceNoPatch");
	gAppleFw = bootArg("-rceAppleFw");
	gNoEng = bootArg("-rceNoEng");
	gNoSdma = bootArg("-rceNoSdma");
	gNoHdmiAudio = bootArg("-rceNoHdmiAudio");
	gNoProbeGate = bootArg("-rceNoProbeGate");
	gNoAsic = bootArg("-rceNoAsic");
	gNoFbGuard = bootArg("-rceNoFbGuard");
	gNoAccProbe = bootArg("-rceNoAccProbe");
	gNoMmSkip = bootArg("-rceNoMmSkip");
	gMmSkip = bootArg("-rceMmSkip");
	gUvdCap = bootArg("-rceUvdCap");
	gNoDcCaps = bootArg("-rceNoDcCaps");
	gTwoSdma = bootArg("-rceTwoSdma");
	gVmptPanic = bootArg("-rceVmptPanic");
	gSdmaFam = bootArg("-rceSdmaFam");
	gPageQ = bootArg("-rcePageQ");
	gHangLog = bootArg("-rceHangLog");
	gNoRegDump = bootArg("-rceNoRegDump");
	gNoSdmaExp = bootArg("-rceNoSdmaExp");
	// ---------------------------------------------------------------------------------------
	// 2026-12-10 14:50: the fixes that make this driver work live in CODE now, not in boot-args.
	// Boot-args shrink to only what the kernel/booter needs (amfi_get_out_of_my_way=1 plus user
	// audio/bluetooth settings). Each item that used to be an opt-in flag is now the default and
	// keeps an explicit escape in case a boot has to be bisected:
	//   -rceLive            -> default ON  (escape -rceDry / -rceNoLive)
	//   -rceSdmaPwr         -> default ON  (escape -rceNoSdmaPwr)
	//   -rceDcnIntEn        -> default ON  (escape -rceNoDcnIntEn)
	//   -rceQuiet           -> default ON  (escape -rceNoQuiet)
	// Diagnostic threads
	// (-rceWatch, -rceAccProbe*, -rceAlive) stay opt-in: nothing runs unless asked for.
	gLive = !bootArg("-rceDry") && !bootArg("-rceNoLive");
	// Ficha 0064: la comprobacion de version va aqui, antes de abrir personalidades, publicar
	// propiedades o lanzar hilos de parcheo: todo eso cuelga de gLive. Sin boot-arg de escape.
	gOtraVersion = strncmp(kernel_uuid_string, kKernelUuid25G342, 37) != 0;
	if (gOtraVersion) {
		gLive = false;
		IOLog(RCE_TAG "esta version de macOS no esta soportada (solo 26.7.3 / 25G342): UUID del kernel encontrado=%.36s esperado=%s; el driver queda apagado\n",
		      kernel_uuid_string, kKernelUuid25G342);
	}
	gNoSdmaPwr = bootArg("-rceNoSdmaPwr");
	gDcnIntEn = !bootArg("-rceNoDcnIntEn");
	gQuiet = !bootArg("-rceNoQuiet");
	// v28: los re-commits de maps capturados (v13/v17/v21/v22) paniquean con "IOGMD: not wired"
	// si el IOAccelMemory todavia no esta wired. Default OFF; -rceCommitRetry los prende.
	gRetryCommits = bootArg("-rceCommitRetry");
	// v43 (E7, re/static/DECISION.md §8): el fix es el hook de prepare con el bit 0x400. El
	// hilo kernel de prepare/commit (v38-v42) se APAGA cuando el hook esta activo: un boot =
	// una sola variable, para que un NACK o un panic sean atribuibles (E3).
	gMapDirty = bootArg("-rceMapDirty");
	gMapDirty201 = bootArg("-rceMapDirty201");
	gMapDirtyPte = bootArg("-rceMapDirtyPte");
	gMapDirtyRef = bootArg("-rceMapDirtyRef");
	// v45 (D2 §5.4): NoRS deja el master sin el ancla; HookBit devuelve al hook de prepare el OR
	// de 0x400 (comportamiento v43/v44, solo para aislar culpables). Defaults: ambos OFF.
	gMapDirtyNoRS = bootArg("-rceMapDirtyNoRS");
	gMapDirtyHookBit = bootArg("-rceMapDirtyHookBit");
	// v48 (D3 §3): con el master ON el hook-bit pasa a default ON (comportamiento v43);
	// -rceMapDirtyNoHookBit recupera la v47 (read-only) y -rceMapDirtyHookBit sigue idempotente.
	if (!gMapDirtyHookBit) gMapDirtyHookBit = gMapDirty && !bootArg("-rceMapDirtyNoHookBit");
	gMapDirtyCross = bootArg("-rceMapDirtyCross");   // v47 (R4-F2): escape del guard de ventana
	// v48 (D3 §2): el barrido por pins (L1) va ON con el master; -rceMapDirtyNoSweep lo apaga.
	gMapDirtySweep = gMapDirty && !bootArg("-rceMapDirtyNoSweep");
	gGlPrepare = bootArg("-rceGlPrepare") && !gMapDirty;
	gNoFlusher = bootArg("-rceNoFlusher");
	// -rceAccProbe / -rceAccProbeAll are NOT optional probes, despite the name: patchAccelPhaseProbe
	// hooks the accelerator start path. Without them the boot dies with a page fault
	// (Kernel-2026-12-10-145755.panic, boot with these flags
	// removed). Both are therefore defaults now; the display alloc/init hooks live behind
	// gAccProbeAll, so both defaults are required together.
	gAccProbe = !bootArg("-rceNoAccProbe");
	gAccProbeAll = !bootArg("-rceNoAccProbeAll");
	gGlProbe = !bootArg("-rceNoGlProbe");
	gVmidProbe = bootArg("-rceVmidProbe");
	gCtxProbe = bootArg("-rceCtxProbe");   // ficha 0015: sonda de asignacion VMID/contexto (opt-in)
	// v10: el hook de mapMemory quedo en OPT-IN: el boot v9 lo instalo (glmm:on@60s) y aun asi
	// mm=0 con gltest2 mapeando => esa funcion NO es el camino que usan los mapeos del task GL.
	gMapMemProbe = bootArg("-rceMapMemProbe");
	gNoAgp = bootArg("-rceNoAgp");
	gNoIhHook = bootArg("-rceNoIhHook");
	gNoIhFix = bootArg("-rceNoIhFix");
	gIhWbKeep = bootArg("-rceIhWb");
	gNoVramFix = bootArg("-rceNoVramFix");
	gNoMapProcFix = bootArg("-rceNoMapProcFix");
	gNoCtxRepair = bootArg("-rceNoCtxRepair");
	gNoGlBudget = bootArg("-rceNoGlBudget");
	gNoRbPlus = bootArg("-rceNoRbPlus");
	gNoWakeFix = bootArg("-rceNoWakeFix");
	gNoIhKick = bootArg("-rceNoIhKick");
	gIrqRearm = bootArg("-rceIrqRearm");
	gNoDispWake = bootArg("-rceNoDispWake");
	gNoPmWake = bootArg("-rceNoPmWake");
	gNoCpInt = bootArg("-rceNoCpInt");
	gNoTsProbe = !bootArg("-rceTsProbe");   // v62: sonda solo si se pide
	gNoPmClk = bootArg("-rceNoPmClk");
	gAccEarly = bootArg("-rceAccEarly");
	gAlive = bootArg("-rceAlive");
	gNoNvram = bootArg("-rceNoNvram");
	gNoSdmaRstFix = bootArg("-rceNoSdmaRstFix");
	gNoDcnDest = bootArg("-rceNoDcnDest");
	gNoDispFix = bootArg("-rceNoDispFix");
	gNoDispReg = bootArg("-rceNoDispReg");
	gNoAgdcForce = bootArg("-rceNoAgdcForce");
	gNoSwVblank = bootArg("-rceNoSwVblank");
	// 2026-12-10 12:50: the 12:47 boot PROVED the opposite of the 12:45 hypothesis: with the thread
	// no longer clearing fresh events, the VUPDATE/VBLANK IH sources collapsed from 59/s to 0.26/s
	// (seen=139094 polls with the bit still set, stale=555/554). Apple does NOT clear those bits;
	// our acknowledgement is what keeps the display interrupt sources alive. Default is therefore
	// the original always-clear behaviour again; the stale-only mode stays available as
	// -rceSwStale for experiments.
	gSwAck = !bootArg("-rceSwStale");
	gNoTxnFix = bootArg("-rceNoTxnFix");
	gAllowGfxOff = bootArg("-rceGfxOff");
	gGcInvWait = bootArg("-rceGcInvWait");
	gNoVmpPoll = bootArg("-rceNoVmpPoll");
	gNoGfxInv = bootArg("-rceNoGfxInv");
	gDumpNoPanic = bootArg("-rceDumpNoPanic");   // ficha 0020 (a): rceDumpAt sin panic
	gPantOn = bootArg("-rcePantalla");           // ficha 0020 (b): sonda P1 de solo lectura
	gH6On = bootArg("-rceH6");                  // ficha 0031: sonda H6 pasiva (OFF por defecto)
	gSwz0On = !bootArg("-rceNoSwz0");             // ficha 0038 B: swizzle 0 (ON por defecto; -rceNoSwz0 lo apaga; -rceSwz0 aceptado sin efecto)
	gProbe49 = bootArg("-rce49");               // ficha 0049: sonda de solo lectura (OFF por defecto)
	gProbe62 = bootArg("-rce62");               // ficha 0062: sonda de solo lectura (OFF por defecto)
	gReposoProbe = bootArg("-rceReposoProbe");   // ficha 0036: sonda de reposo (OFF por defecto)
	gSleepNoBlock = !bootArg("-rceNoSleepNoBlock");   // ficha 0038 C: no bloquear contexto por reposo (ON por defecto; -rceNoSleepNoBlock lo apaga; -rceSleepNoBlock aceptado sin efecto)
	gFlipOpt1 = !bootArg("-rceNoFlipOpt1");       // ficha 0038 A: Flip Option 1 fail-closed (ON por defecto; -rceNoFlipOpt1 lo apaga; -rceFlipOpt1 aceptado sin efecto)
	{
		uint32_t d = 0;
		if (PE_parse_boot_argn("rceDelay", &d, sizeof(d))) gEngDelay = d;
		d = 0;
		if (PE_parse_boot_argn("rceDumpAt", &d, sizeof(d)) && d) {
			gDumpAt = d;
			thread_t th = nullptr;
			if (kernel_thread_start(&dumpStatePanic, nullptr, &th) == KERN_SUCCESS)
				thread_deallocate(th);
		}
		d = 0;
		if (PE_parse_boot_argn("rcePanicAt", &d, sizeof(d)) && d) {
			gPanicAt = d;
			thread_t th = nullptr;
			if (kernel_thread_start(&panicWatchdog, nullptr, &th) == KERN_SUCCESS)
				thread_deallocate(th);
			th = nullptr;
			if (kernel_thread_start(&sdmaExpThread, nullptr, &th) == KERN_SUCCESS)
				thread_deallocate(th);
		} else if (bootArg("-rceWatch")) {
			// 10:15 watch mode: probes + periodic IOLog, no forced panic (gPanicAt stays 0)
			thread_t th = nullptr;
			if (kernel_thread_start(&sdmaExpThread, nullptr, &th) == KERN_SUCCESS)
				thread_deallocate(th);
		}
	}
	snprintf(gStatus, sizeof(gStatus), "start=ok mode=%s", gOtraVersion ? "otra-version" : (gLive ? "live" : "dry"));
	IOLog(RCE_TAG "%s matchOff=%d propsOff=%d copies=%d matchNow=%d\n",
	      gStatus, gMatchOff, gPropsOff, gCopies, gMatchNow);

	gProbeRequested = bootArg("-rceProbeHwLibs");
	if (gProbeRequested) startHwLibsProbe();

	// Dry runs stay otherwise passive: no personality, no property.
	if (!gLive) return KERN_SUCCESS;

	startHeartbeat();
	if (gReposoProbe) startReposoProbe();   // ficha 0036
	if (gProbe49) startProbe49();           // ficha 0049
	if (gProbe62) startProbe62();           // ficha 0062
	if (gAlive) startAlive();
	if (!gNoAgp) {
		thread_t th = nullptr;
		if (kernel_thread_start(&agpFixThread, nullptr, &th) == KERN_SUCCESS) thread_deallocate(th);
	}
	if (gPantOn) {
		thread_t th = nullptr;
		if (kernel_thread_start(&pantallaThread, nullptr, &th) == KERN_SUCCESS) thread_deallocate(th);
	}
	if (!gPatchOff) startHwLibsPatch();
	if (!gPropsOff) startInjection();

	if (!gMatchOff) {
		bool patched = false;
		if (!gCopies) patched = patchPersonalities();
		if (patched) {
			snprintf(gStatus, sizeof(gStatus), "start=ok mode=live match=patched");
		} else {
			addPersonalityCopies(gMatchNow);
		}
	}
	return KERN_SUCCESS;
}

extern "C" kern_return_t RenoirEnable_kern_stop(kmod_info_t *, void *)
{
	return KERN_SUCCESS;
}
