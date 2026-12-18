extern "C" {
#include <security/pam_modules.h>
#include <security/pam_ext.h>
}
#include <systemd/sd-bus.h>

#include <iostream>
#include <atomic>
#include <thread>
#include <cstring>
#include <memory>

#include <unistd.h>

const char* PROMPT = "Fingerprint or Password: ";

enum Result {
    ONGOING,
    PASSWORD_OK,
    FINGERPRINT_OK,
    ERROR,
};

struct Context {
    pam_handle_t* handle;
    const char* user;
    std::atomic<Result> result;
};

void password(std::shared_ptr<Context> ctx);
void fingerprint(std::shared_ptr<Context> ctx);

PAM_EXTERN int pam_sm_authenticate(pam_handle_t* pamh, int flags, int argc, const char** argv) {
    auto ctx = std::make_shared<Context>();
    ctx->handle = pamh;
    if (pam_get_user(ctx->handle, &ctx->user, NULL) != PAM_SUCCESS)
        return PAM_USER_UNKNOWN;

    std::thread pw(password, ctx);
    std::thread fp(fingerprint, ctx);

    ctx->result.wait(ONGOING);

    pw.detach();
    fp.join();

    switch (ctx->result.load()) {
    case PASSWORD_OK:
        return PAM_IGNORE;
    case FINGERPRINT_OK:
        if (isatty(0)) std::cout << std::endl;
        return PAM_SUCCESS;
    default:
        break;
    }

    return PAM_AUTH_ERR;
}

// boilerplate
PAM_EXTERN int pam_sm_setcred(pam_handle_t* pamh, int flags, int argc, const char** argv) {
    return PAM_SUCCESS;
}
PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t* pamh, int flags, int argc, const char** argv) {
    return PAM_SUCCESS;
}

void password(std::shared_ptr<Context> ctx) {
    const char* input;
    Result expected = ONGOING;
    Result next = (pam_get_authtok(ctx->handle, PAM_AUTHTOK, &input, PROMPT) == PAM_SUCCESS)
                      ? (pam_set_item(ctx->handle, PAM_AUTHTOK, input), PASSWORD_OK)
                      : ERROR;
    if (ctx->result.compare_exchange_strong(expected, next))
        ctx->result.notify_all();
}

static int fingerprint_match(sd_bus_message* m, void* args, sd_bus_error* ret_error) {
    auto* ctx = static_cast<Context*>(args);

    const char* status = nullptr;
    if (sd_bus_message_read(m, "sb", &status, nullptr) < 0)
        return 0;

    if (std::strcmp(status, "verify-match") == 0) {
        Result expected = ONGOING;
        if (ctx->result.compare_exchange_strong(expected, FINGERPRINT_OK))
            ctx->result.notify_all();
    }

    return 0;
}
void fingerprint(std::shared_ptr<Context> ctx) {
    sd_bus* bus = nullptr;
    sd_bus_error error = SD_BUS_ERROR_NULL;
    sd_bus_message* msg = nullptr;
    sd_bus_slot* slot = nullptr;
    const char* device_path = nullptr;

    if (sd_bus_open_system(&bus) < 0)
        return;

    if (sd_bus_call_method(
            bus,
            "net.reactivated.Fprint",
            "/net/reactivated/Fprint/Manager",
            "net.reactivated.Fprint.Manager",
            "GetDefaultDevice",
            &error,
            &msg,
            "") < 0) goto cleanup;

    if (sd_bus_message_read(msg, "o", &device_path) < 0)
        goto cleanup;

    if (sd_bus_call_method(
            bus,
            "net.reactivated.Fprint",
            device_path,
            "net.reactivated.Fprint.Device",
            "Claim",
            &error,
            nullptr,
            "s",
            ctx->user) < 0) goto cleanup;

    if (sd_bus_match_signal(
            bus,
            &slot,
            "net.reactivated.Fprint",
            device_path,
            "net.reactivated.Fprint.Device",
            "VerifyStatus",
            fingerprint_match,
            ctx.get()) < 0) goto cleanup;

    if (sd_bus_call_method(
            bus,
            "net.reactivated.Fprint",
            device_path,
            "net.reactivated.Fprint.Device",
            "VerifyStart",
            &error,
            nullptr,
            "s",
            "any") < 0) goto cleanup;

    while (ctx->result.load() == ONGOING) {
        if (sd_bus_process(bus, nullptr) <= 0) {
            if (sd_bus_wait(bus, 10000) < 0) break;
        }
    }

cleanup:
    if (device_path) {
        sd_bus_call_method(
            bus,
            "net.reactivated.Fprint",
            device_path,
            "net.reactivated.Fprint.Device",
            "Release",
            &error,
            nullptr,
            "");
    }
    sd_bus_error_free(&error);
    sd_bus_message_unref(msg);
    sd_bus_slot_unref(slot);
    sd_bus_unref(bus);
}
