// Propiedades del dispositivo. Ficha 0001 (Tarea 6): filtros IOPropertyMatch de las tres personalidades.
// Ficha 0063: nombre de la grafica (model, ATY,FamilyName, ATY,DeviceName), tipo OSData con el cero final incluido.
// Las tres o ninguna: parseModelNameFromEfi (apple/x6kfb.s 0x3bd40-0x3be2c) da exito con una sola, y si existe
// `model`, reportBrandingInformation (0x4c3ce-0x4c3e4) no publica las otras dos, que leen OpenGL y Metal.
// Cada entrada lleva al lado su fuente (Info.plist de Apple o binario de Apple con su direccion).
struct Prop { const char *name; PropKind kind; uint64_t num; const void *ptr; uint32_t len; };
static const Prop kProps[] = {
    {"LoadController", kBool, 1, nullptr, 0},  // apple/Info-AMDRadeonX6000Framebuffer.plist:167-170; apple/x6kfb.s:0x44a54
    {"LoadHWServices", kBool, 1, nullptr, 0},  // apple/Info-AMDRadeonX5000HWServices.plist:63-66; apple/x6kfb.s:0x44a25
    {"LoadAccelerator", kBool, 1, nullptr, 0}, // apple/Info-AMDRadeonX5000.plist:113-116; apple/x6kfb.s:0x44a72
    {"model", kData, 0, "AMD Radeon Graphics", sizeof("AMD Radeon Graphics")}, // apple/x6kfb.s:0x3bd54 (ficha 0063); 20 bytes
    {"ATY,FamilyName", kData, 0, "Radeon", sizeof("Radeon")},                  // apple/x6kfb.s:0x3bdb5 (ficha 0063); 7 bytes
    {"ATY,DeviceName", kData, 0, "Graphics", sizeof("Graphics")},              // apple/x6kfb.s:0x3bdec (ficha 0063); 9 bytes
    // Ficha 0069: llave propia, SIEMPRE la ultima. Es el IOPropertyMatch de nuestra copia de AMDRadeonX6000_AmdGpuWrangler
    // (la unica sin llave de Apple); IOService.cpp:7872-7905 evalua IOPropertyMatch contra el nodo en cada pasada.
    {"RenoirEnableListo", kBool, 1, nullptr, 0},
};
static const unsigned kPropCount = 7;
