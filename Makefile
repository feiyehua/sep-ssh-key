TARGET := iphone:clang:latest:16.0
ARCHS := arm64
THEOS_PACKAGE_SCHEME := rootless

include $(THEOS)/makefiles/common.mk

SHARED := Sources/Wire.swift Sources/UnixSocket.swift

APPLICATION_NAME := SEPSSHAgent
SEPSSHAgent_FILES := $(SHARED) App/ApprovalApp.swift App/Signer.swift
SEPSSHAgent_FRAMEWORKS := UIKit SwiftUI CryptoKit LocalAuthentication Security UserNotifications
SEPSSHAgent_RESOURCE_FILES := Packaging/Info.plist
SEPSSHAgent_CODESIGN_FLAGS := -SPackaging/Entitlements.plist
SEPSSHAgent_LDFLAGS := -Wl,-ld_classic,-no_fixup_chains

TOOL_NAME := sepsshagentd
sepsshagentd_FILES := $(SHARED) Sources/Daemon.swift App/Signer.swift Sources/DaemonNotifications.m
sepsshagentd_FRAMEWORKS := Foundation CryptoKit LocalAuthentication Security UserNotifications
sepsshagentd_CFLAGS := -fobjc-arc
sepsshagentd_SWIFT_BRIDGING_HEADER := Sources/DaemonNotifications.h
sepsshagentd_CODESIGN_FLAGS := -SPackaging/DaemonEntitlements.plist
sepsshagentd_INSTALL_PATH := /usr/libexec
sepsshagentd_LDFLAGS := -Wl,-ld_classic,-no_fixup_chains

include $(THEOS_MAKE_PATH)/application.mk
include $(THEOS_MAKE_PATH)/tool.mk

.PHONY: ipa
ipa: stage
	mkdir -p .build/theos/Payload
	ditto "$(THEOS_STAGING_DIR)/Applications/SEPSSHAgent.app" .build/theos/Payload/SEPSSHAgent.app
	ditto -c -k --norsrc --keepParent .build/theos/Payload .build/theos/SEPSSHAgent.ipa
