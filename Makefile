# 用 library.mk 而非 tweak.mk:
#   tweak.mk 会强制链接 CydiaSubstrate, 产物带
#     LC_LOAD_DYLIB /Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate
#   LiveContainer 的 TweakLoader 不重写这条依赖 -> dlopen 失败
#     Library not loaded / Symbol not found (_MSHookMessageEx)
#   library.mk 生成普通 dylib, 无 substrate 依赖。

TARGET := iphone:clang:16.5:15.0
ARCHS = arm64

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = AlipayHKReset
AlipayHKReset_FILES = Tweak.m
AlipayHKReset_CFLAGS = -fobjc-arc -Wno-deprecated-declarations -Wno-unused-variable
AlipayHKReset_FRAMEWORKS = UIKit Foundation Security CoreFoundation

include $(THEOS_MAKE_PATH)/library.mk
