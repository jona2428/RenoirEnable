// Propiedades del dispositivo. Ficha 0001 (Tarea 6): filtros IOPropertyMatch de las tres personalidades.
// Cada entrada lleva al lado su fuente (Info.plist de Apple o binario de Apple con su direccion).
struct Prop { const char *name; PropKind kind; uint64_t num; const void *ptr; uint32_t len; };
static const Prop kProps[] = {
    {"LoadController", kBool, 1, nullptr, 0},  // apple/Info-AMDRadeonX6000Framebuffer.plist:167-170; apple/x6kfb.s:0x44a54
    {"LoadHWServices", kBool, 1, nullptr, 0},  // apple/Info-AMDRadeonX5000HWServices.plist:63-66; apple/x6kfb.s:0x44a25
    {"LoadAccelerator", kBool, 1, nullptr, 0}, // apple/Info-AMDRadeonX5000.plist:113-116; apple/x6kfb.s:0x44a72
};
static const unsigned kPropCount = 3;
