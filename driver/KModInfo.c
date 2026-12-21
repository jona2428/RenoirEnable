#include <mach/mach_types.h>
#include <mach/kmod.h>
extern kern_return_t _start(kmod_info_t *ki, void *d);
extern kern_return_t _stop(kmod_info_t *ki, void *d);
extern kern_return_t RenoirEnable_kern_start(kmod_info_t *ki, void *d);
extern kern_return_t RenoirEnable_kern_stop(kmod_info_t *ki, void *d);
__attribute__((visibility("default"))) KMOD_EXPLICIT_DECL(org.jona.RenoirEnable, "0.1.1", _start, _stop)
__private_extern__ kmod_start_func_t *_realmain = RenoirEnable_kern_start;
__private_extern__ kmod_stop_func_t *_antimain = RenoirEnable_kern_stop;
__private_extern__ int _kext_apple_cc = __APPLE_CC__;
