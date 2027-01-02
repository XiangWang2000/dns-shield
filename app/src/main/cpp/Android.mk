DNS_SHIELD_PATH := $(call my-dir)
HEV_PATH := $(DNS_SHIELD_PATH)/hev
include $(HEV_PATH)/third-part/yaml/Android.mk
include $(HEV_PATH)/third-part/lwip/Android.mk
include $(HEV_PATH)/third-part/hev-task-system/Android.mk

LOCAL_PATH := $(DNS_SHIELD_PATH)
SRCDIR := $(HEV_PATH)/src
include $(HEV_PATH)/build.mk
include $(CLEAR_VARS)
LOCAL_MODULE := dns-shield-tcp
# Use the tunnel library directly. DNS Shield owns the JNI entry points and session lifetime.
LOCAL_SRC_FILES := dns-shield-tcp.c $(patsubst $(SRCDIR)/%,hev/src/%,\
    $(filter-out $(SRCDIR)/hev-main.c $(SRCDIR)/hev-jni.c,$(SRCFILES)))
LOCAL_C_INCLUDES := $(SRCDIR) $(SRCDIR)/misc $(SRCDIR)/core/include \
    $(HEV_PATH)/third-part/yaml/include $(HEV_PATH)/third-part/hev-task-system/include \
    $(HEV_PATH)/third-part/lwip/src/include $(HEV_PATH)/third-part/lwip/src/ports/include
LOCAL_CFLAGS := -DFD_SET_DEFINED -DSOCKLEN_T_DEFINED -DENABLE_LIBRARY -fno-stack-clash-protection -fvisibility=hidden
ifeq ($(TARGET_ARCH_ABI),armeabi-v7a)
LOCAL_CFLAGS += -mfpu=neon
endif
LOCAL_STATIC_LIBRARIES := yaml lwip hev-task-system
LOCAL_LDFLAGS := -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384
include $(BUILD_SHARED_LIBRARY)
