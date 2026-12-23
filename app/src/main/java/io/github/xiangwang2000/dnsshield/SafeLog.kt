package io.github.xiangwang2000.dnsshield

import android.util.Log

/**
 * Release builds record only the exception class name: stack traces and third-party exception
 * messages can contain resolver hosts, query names or endpoint paths.
 */
internal fun logError(tag: String, message: String, throwable: Throwable? = null) {
    if (throwable == null) {
        Log.e(tag, message)
    } else if (BuildConfig.DEBUG) {
        Log.e(tag, message, throwable)
    } else {
        Log.e(tag, "$message (${throwable.javaClass.simpleName})")
    }
}

internal fun logWarning(tag: String, message: String, throwable: Throwable? = null) {
    if (throwable == null) {
        Log.w(tag, message)
    } else if (BuildConfig.DEBUG) {
        Log.w(tag, message, throwable)
    } else {
        Log.w(tag, "$message (${throwable.javaClass.simpleName})")
    }
}
