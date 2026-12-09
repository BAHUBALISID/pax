#include "pax/pax.h"

#include <stdio.h>
#include <string.h>

static int sample_pre_request(pax_plugin_context_t* ctx) {
    if (!ctx || !ctx->url) return 1;
    /* Reject obviously dangerous schemes even if called programmatically */
    if (strstr(ctx->url, "gopher://") == ctx->url) {
        return 1;
    }
    return 0;
}

static void sample_post_response(const pax_plugin_context_t* ctx) {
    (void)ctx;
}

static const pax_plugin_descriptor_t kDescriptor = {
    PAX_PLUGIN_API_VERSION,
    "pax-sample-audit",
    "0.1.0",
    "Reference PAX v1 plugin enforcing safe URL scheme hygiene",
    NULL,
    sample_pre_request,
    sample_post_response
};

#if defined(_WIN32)
__declspec(dllexport)
#else
__attribute__((visibility("default")))
#endif
const pax_plugin_descriptor_t* pax_plugin_entry(void) {
    return &kDescriptor;
}
