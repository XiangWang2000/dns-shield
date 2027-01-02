#include <jni.h>
#include <pthread.h>
#include <stdbool.h>
#include <lwip/init.h>
#include <hev-task-system.h>
#include <hev-socks5-misc.h>
#include <hev-socks5-logger.h>
#include "hev-config.h"
#include "hev-logger.h"
#include "hev-socks5-tunnel.h"

// Kotlin grants exclusive ownership until the native thread has joined. A stop
// outside HEV's init/fini interval would otherwise target the following session.
static pthread_mutex_t session = PTHREAD_MUTEX_INITIALIZER;
static bool stopping;
static bool running;

JNIEXPORT void JNICALL
Java_io_github_xiangwang2000_dnsshield_service_NativeDnsTcp_prepare(
    JNIEnv *env, jobject self) {
    pthread_mutex_lock(&session);
    stopping = false;
    pthread_mutex_unlock(&session);
}

JNIEXPORT void JNICALL
Java_io_github_xiangwang2000_dnsshield_service_NativeDnsTcp_stop(
    JNIEnv *env, jobject self) {
    pthread_mutex_lock(&session);
    if (!stopping && running) hev_socks5_tunnel_stop();
    stopping = true;
    pthread_mutex_unlock(&session);
}

JNIEXPORT jint JNICALL
Java_io_github_xiangwang2000_dnsshield_service_NativeDnsTcp_run(
    JNIEnv *env, jobject self, jstring config, jint fd) {
    const char *text = (*env)->GetStringUTFChars(env, config, NULL);
    if (!text) return -1;
    jsize length = (*env)->GetStringUTFLength(env, config);
    int result = hev_config_init_from_str((const unsigned char *)text, length);
    (*env)->ReleaseStringUTFChars(env, config, text);
    if (result < 0) return result;

    hev_socks5_set_connect_timeout(hev_config_get_misc_connect_timeout());
    hev_socks5_set_tcp_timeout(hev_config_get_misc_tcp_read_write_timeout());
    int level = hev_config_get_misc_log_level();
    if (hev_logger_init(level, NULL) < 0) return -1;
    result = hev_socks5_logger_init(level, NULL);
    if (result < 0) goto close_logger;
    result = hev_task_system_init();
    if (result < 0) goto close_socks_logger;
    lwip_init();
    result = hev_socks5_tunnel_init(fd);
    if (result >= 0) {
        pthread_mutex_lock(&session);
        bool start = !stopping;
        running = start;
        pthread_mutex_unlock(&session);
        if (start) result = hev_socks5_tunnel_run();
        pthread_mutex_lock(&session);
        running = false;
        pthread_mutex_unlock(&session);
        hev_socks5_tunnel_fini();
    }
    lwip_fini();
    hev_task_system_fini();
close_socks_logger:
    hev_socks5_logger_fini();
close_logger:
    hev_logger_fini();
    return result;
}
