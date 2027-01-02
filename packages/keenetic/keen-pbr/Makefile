include $(TOPDIR)/rules.mk

KEEN_PBR_PACKAGE_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
KEEN_PBR_SRC ?= $(abspath $(KEEN_PBR_PACKAGE_DIR)/../../..)
KEEN_PBR_VERSION_FILE := $(firstword $(wildcard \
	$(KEEN_PBR_PACKAGE_DIR)/version.mk \
	$(KEEN_PBR_SRC)/version.mk \
	$(KEEN_PBR_PACKAGE_DIR)/../../../version.mk))
include $(KEEN_PBR_VERSION_FILE)
PKG_NAME:=keen-pbr
PKG_VERSION:=$(KEEN_PBR_VERSION)
PKG_RELEASE:=$(KEEN_PBR_RELEASE)

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk

PKG_BUILD_DIR=$(BUILD_DIR)/$(PKG_NAME)$(if $(BUILD_VARIANT),-$(BUILD_VARIANT))/$(PKG_NAME)-$(PKG_VERSION)
CMAKE_BINARY_SUBDIR:=cmake-build

KEEN_PBR_FRONTEND_DIST ?= $(KEEN_PBR_SRC)/frontend/dist
KEEN_PBR_FULL_CONFIG ?= $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/keen-pbr/config.full.example.json
KEEN_PBR_HEADLESS_CONFIG ?= $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/keen-pbr/config.headless.example.json
KEEN_PBR_CMAKE_INSTALL_BINDIR ?= usr/bin
KEEN_PBR_STAGED_BINDIR ?= opt/$(KEEN_PBR_CMAKE_INSTALL_BINDIR)
KEEN_PBR_OBJCOPY ?= $(if $(TARGET_CROSS),$(TARGET_CROSS)objcopy,objcopy)
KEEN_PBR_DEBUG_ARTIFACT_DIR ?= $(PKG_BUILD_DIR)/debug-artifacts/$(BUILD_VARIANT)
KEEN_PBR_STAGED_BIN ?= $(PKG_INSTALL_DIR)/$(KEEN_PBR_STAGED_BINDIR)/keen-pbr
KEEN_PBR_TRANSPORT_MANAGER_BIN ?=
KEEN_PBR_KEENFLOW_BIN ?=
KEEN_PBR_COMMIT ?= unknown

define KeenPbr/EmitDebugSymbol
	@if [ -f "$(KEEN_PBR_STAGED_BIN)" ] && command -v "$(KEEN_PBR_OBJCOPY)" >/dev/null 2>&1; then \
		mkdir -p "$(KEEN_PBR_DEBUG_ARTIFACT_DIR)"; \
		"$(KEEN_PBR_OBJCOPY)" --only-keep-debug \
			"$(KEEN_PBR_STAGED_BIN)" \
			"$(KEEN_PBR_DEBUG_ARTIFACT_DIR)/keen-pbr.debug"; \
	fi
endef

#
# Common blocks
#

define Build/Prepare
	rm -rf $(PKG_BUILD_DIR)
	mkdir -p $(PKG_BUILD_DIR)
	rsync -a --delete \
		--exclude='.git' \
		--exclude='build' \
		--exclude='**/.cache' \
		--exclude='frontend/node_modules' \
		--exclude='frontend/dist' \
		$(KEEN_PBR_SRC)/ $(PKG_BUILD_DIR)/
ifneq ($(BUILD_VARIANT),headless)
	mkdir -p $(PKG_BUILD_DIR)/frontend
	cp -a $(KEEN_PBR_FRONTEND_DIST) $(PKG_BUILD_DIR)/frontend/dist
	@test -d $(PKG_BUILD_DIR)/frontend/dist || (echo "Missing frontend/dist (provide frontend-build artifacts in KEEN_PBR_FRONTEND_DIST)"; false)
endif
endef

CMAKE_OPTIONS += \
	-DKEEN_PBR_RELEASE:STRING=$(KEEN_PBR_RELEASE) \
	-DKEEN_PBR_COMMIT:STRING=$(KEEN_PBR_COMMIT) \
	-DPROBE_IP_PUBLIC_KEY:STRING=$(PROBE_IP_PUBLIC_KEY) \
	-DKEEN_PBR_DEFAULT_CONFIG_PATH:STRING=/opt/etc/keen-pbr/config.json \
	-DKEEN_PBR_CONTROL_SOCKET:STRING=/opt/var/run/keen-pbr/control.sock \
	-DKEEN_PBR_RESOLVER_FALLBACK_CONFIG:STRING=/opt/etc/keen-pbr/dnsmasq-fallback.conf \
	-DKEEN_PBR_SYSTEM_RESOLVER_HOOK:STRING=/opt/usr/lib/keen-pbr/dnsmasq.sh \
	-DKEEN_PBR_TARGET_OS:STRING=keenetic \
	-DKEEN_PBR_USE_LIBUNWIND=OFF \
	-DCMAKE_INSTALL_BINDIR:PATH=$(KEEN_PBR_CMAKE_INSTALL_BINDIR) \
	-DCMAKE_INSTALL_LIBDIR:PATH=usr/lib \
	-DUSE_KEENETIC_API=ON \
	-DCMAKE_BUILD_TYPE=MinSizeRel

ifneq ($(BUILD_VARIANT),headless)
  CMAKE_OPTIONS += \
	-DKEEN_PBR_FRONTEND_ROOT:STRING=/opt/usr/share/keen-pbr/frontend \
	-DWITH_API=ON
else
  CMAKE_OPTIONS += \
	-DWITH_API=OFF
endif

#
# keen-pbr blocks
#

define Package/keen-pbr
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Keen Policy-Based Routing (full)
  VERSION:=$(PKG_VERSION)-$(PKG_RELEASE)
  DEPENDS:=+conntrack +dnsmasq +flock +ipset +iptables +libatomic +libcurl +libopenssl +libsodium +libnl-core +libnl-route +libstdcpp +zlib +libzstd +openssl-util
  VARIANT:=full
endef

define Package/keen-pbr/description
  Policy-based routing daemon for OpenWRT and Keenetic routers with REST API and WebUI.
  Built from source commit $(KEEN_PBR_COMMIT).
endef

define Package/keen-pbr/conffiles
/opt/etc/keen-pbr/config.json
/opt/etc/keen-pbr/defaults
/opt/etc/keen-pbr/local.lst
/opt/etc/keen-pbr/dnsmasq-fallback.conf
/opt/etc/keen-pbr/transports.json
endef

define Package/keen-pbr/install
	$(INSTALL_DIR) $(1)/opt/etc/init.d
	$(INSTALL_DIR) $(1)/opt/etc/keen-pbr
	$(INSTALL_DIR) $(1)/opt/etc/keen-pbr/keys
	$(INSTALL_DIR) $(1)/opt/etc/ndm/netfilter.d
	$(INSTALL_DIR) $(1)/opt/usr/bin
	$(INSTALL_DIR) $(1)/opt/usr/lib/keen-pbr
	$(INSTALL_DIR) $(1)/opt/usr/share/keen-pbr/frontend
	$(INSTALL_DIR) $(1)/opt/usr/share/keen-pbr/nfqws-blobs
	$(INSTALL_DIR) $(1)/opt/usr/share/keen-pbr/nfqws-lua
	$(INSTALL_DIR) $(1)/opt/usr/share/keen-pbr/nfqws-strategies
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/$(KEEN_PBR_STAGED_BINDIR)/keen-pbr $(1)/opt/usr/bin/keen-pbr
	@test -f "$(KEEN_PBR_TRANSPORT_MANAGER_BIN)" || (echo "Missing transport-manager binary: $(KEEN_PBR_TRANSPORT_MANAGER_BIN)"; false)
	$(INSTALL_BIN) $(KEEN_PBR_TRANSPORT_MANAGER_BIN) $(1)/opt/usr/bin/transport-manager
	@test -f "$(KEEN_PBR_KEENFLOW_BIN)" || (echo "Missing KeenFlow binary"; false)
	$(INSTALL_BIN) $(KEEN_PBR_KEENFLOW_BIN) $(1)/opt/usr/bin/keenflow-watch
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr $(1)/opt/etc/init.d/S80keen-pbr
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/init.d/S79transport-manager $(1)/opt/etc/init.d/S79transport-manager
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/init.d/S52keen-pbr-ssh-guard $(1)/opt/etc/init.d/S52keen-pbr-ssh-guard
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/init.d/S53keen-pbr-nfqws-tcp $(1)/opt/etc/init.d/S53keen-pbr-nfqws-tcp
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/nfqws-tcp-window.sh $(1)/opt/usr/lib/keen-pbr/nfqws-tcp-window.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/nfqws-observer-update.sh $(1)/opt/usr/lib/keen-pbr/nfqws-observer-update.sh
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/nfqws-tcp-window.awk $(1)/opt/usr/lib/keen-pbr/nfqws-tcp-window.awk
	$(INSTALL_DATA) $(PKG_INSTALL_DIR)/opt/usr/lib/keen-pbr/libkeen-pbr-connndmmark.so $(1)/opt/usr/lib/keen-pbr/libkeen-pbr-connndmmark.so
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/ndm/netfilter.d/099-keen-pbr-nfqws-tcp.sh $(1)/opt/etc/ndm/netfilter.d/099-keen-pbr-nfqws-tcp.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/ndm/netfilter.d/110-keen-pbr-nfqws-tcp.sh $(1)/opt/etc/ndm/netfilter.d/110-keen-pbr-nfqws-tcp.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/keen-pbr/defaults $(1)/opt/etc/keen-pbr/defaults
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/keen-pbr/dnsmasq-fallback.conf $(1)/opt/etc/keen-pbr/dnsmasq-fallback.conf
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.sh $(1)/opt/usr/lib/keen-pbr/dnsmasq.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq-package.sh $(1)/opt/usr/lib/keen-pbr/dnsmasq-package.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/self-update.sh $(1)/opt/usr/lib/keen-pbr/self-update.sh
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/update-channel $(1)/opt/usr/lib/keen-pbr/update-channel
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/release-verify.sh $(1)/opt/usr/lib/keen-pbr/release-verify.sh
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/packages/keys/keenetic-release-public.pem $(1)/opt/etc/keen-pbr/keys/release-public.pem
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/rescue-update.sh $(1)/opt/usr/lib/keen-pbr/rescue-update.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/rescue-startup-guard.sh $(1)/opt/usr/lib/keen-pbr/rescue-startup-guard.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/ssh-boot-guard.sh $(1)/opt/usr/lib/keen-pbr/ssh-boot-guard.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/update-lock.sh $(1)/opt/usr/lib/keen-pbr/update-lock.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/lifecycle-lock.sh $(1)/opt/usr/lib/keen-pbr/lifecycle-lock.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/portable-stat.sh $(1)/opt/usr/lib/keen-pbr/portable-stat.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/install-naive-component.sh $(1)/opt/usr/share/keen-pbr/install-naive-component.sh
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/catalog.json $(1)/opt/usr/share/keen-pbr/catalog.json
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.conf.template $(1)/opt/usr/lib/keen-pbr/dnsmasq.conf.template
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/ndm/netfilter.d/50-keen-pbr-routing.sh $(1)/opt/etc/ndm/netfilter.d/50-keen-pbr-routing.sh
	$(CP) $(PKG_BUILD_DIR)/frontend/dist/. $(1)/opt/usr/share/keen-pbr/frontend/
	chmod -R a=rX,u+w $(1)/opt/usr/share/keen-pbr/frontend
	$(CP) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-strategies/. $(1)/opt/usr/share/keen-pbr/nfqws-strategies/
	chmod -R a=rX,u+w $(1)/opt/usr/share/keen-pbr/nfqws-strategies
	$(CP) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-blobs/. $(1)/opt/usr/share/keen-pbr/nfqws-blobs/
	chmod -R a=rX,u+w $(1)/opt/usr/share/keen-pbr/nfqws-blobs
	$(CP) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/share/keen-pbr/nfqws-lua/. $(1)/opt/usr/share/keen-pbr/nfqws-lua/
	chmod -R a=rX,u+w $(1)/opt/usr/share/keen-pbr/nfqws-lua
	$(INSTALL_CONF) $(KEEN_PBR_FULL_CONFIG) $(1)/opt/etc/keen-pbr/config.json
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/keen-pbr/transports.example.json $(1)/opt/etc/keen-pbr/transports.json
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/keen-pbr/local.lst $(1)/opt/etc/keen-pbr/local.lst
	$(call KeenPbr/EmitDebugSymbol)
endef

define Package/keen-pbr/postinst
$(file <$(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/postinst)
endef

define Package/keen-pbr/prerm
$(file <$(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/prerm)
endef

define Package/keen-pbr/postrm
$(file <$(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/postrm)
endef

#
# keen-pbr-headless blocks
#

define Package/keen-pbr-headless
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Keen Policy-Based Routing (headless)
  VERSION:=$(PKG_VERSION)-$(PKG_RELEASE)
  DEPENDS:=+conntrack +dnsmasq +flock +ipset +iptables +libatomic +libcurl +libnl-core +libnl-route +libstdcpp +zlib +libzstd +openssl-util
  VARIANT:=headless
endef

define Package/keen-pbr-headless/description
  Policy-based routing daemon for OpenWRT and Keenetic routers. REST API and WebUI are NOT included in the headless variant.
  Built from source commit $(KEEN_PBR_COMMIT).
endef

define Package/keen-pbr-headless/conffiles
/opt/etc/keen-pbr/config.json
/opt/etc/keen-pbr/defaults
/opt/etc/keen-pbr/local.lst
/opt/etc/keen-pbr/dnsmasq-fallback.conf
endef

define Package/keen-pbr-headless/install
	$(INSTALL_DIR) $(1)/opt/etc/init.d
	$(INSTALL_DIR) $(1)/opt/etc/keen-pbr
	$(INSTALL_DIR) $(1)/opt/etc/keen-pbr/keys
	$(INSTALL_DIR) $(1)/opt/etc/ndm/netfilter.d
	$(INSTALL_DIR) $(1)/opt/usr/bin
	$(INSTALL_DIR) $(1)/opt/usr/lib/keen-pbr
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/$(KEEN_PBR_STAGED_BINDIR)/keen-pbr $(1)/opt/usr/bin/keen-pbr
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/init.d/S80keen-pbr $(1)/opt/etc/init.d/S80keen-pbr
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/init.d/S52keen-pbr-ssh-guard $(1)/opt/etc/init.d/S52keen-pbr-ssh-guard
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/keen-pbr/defaults $(1)/opt/etc/keen-pbr/defaults
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/keen-pbr/dnsmasq-fallback.conf $(1)/opt/etc/keen-pbr/dnsmasq-fallback.conf
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.sh $(1)/opt/usr/lib/keen-pbr/dnsmasq.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq-package.sh $(1)/opt/usr/lib/keen-pbr/dnsmasq-package.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/release-verify.sh $(1)/opt/usr/lib/keen-pbr/release-verify.sh
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/packages/keys/keenetic-release-public.pem $(1)/opt/etc/keen-pbr/keys/release-public.pem
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/rescue-update.sh $(1)/opt/usr/lib/keen-pbr/rescue-update.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/rescue-startup-guard.sh $(1)/opt/usr/lib/keen-pbr/rescue-startup-guard.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/ssh-boot-guard.sh $(1)/opt/usr/lib/keen-pbr/ssh-boot-guard.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/update-lock.sh $(1)/opt/usr/lib/keen-pbr/update-lock.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/lifecycle-lock.sh $(1)/opt/usr/lib/keen-pbr/lifecycle-lock.sh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/portable-stat.sh $(1)/opt/usr/lib/keen-pbr/portable-stat.sh
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/usr/lib/keen-pbr/dnsmasq.conf.template $(1)/opt/usr/lib/keen-pbr/dnsmasq.conf.template
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/ndm/netfilter.d/50-keen-pbr-routing.sh $(1)/opt/etc/ndm/netfilter.d/50-keen-pbr-routing.sh
	$(INSTALL_CONF) $(KEEN_PBR_HEADLESS_CONFIG) $(1)/opt/etc/keen-pbr/config.json
	$(INSTALL_CONF) $(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/opt/etc/keen-pbr/local.lst $(1)/opt/etc/keen-pbr/local.lst
	$(call KeenPbr/EmitDebugSymbol)
endef

define Package/keen-pbr-headless/postinst
$(file <$(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/postinst-headless)
endef

define Package/keen-pbr-headless/prerm
$(file <$(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/prerm)
endef

define Package/keen-pbr-headless/postrm
$(file <$(PKG_BUILD_DIR)/packages/keenetic/keen-pbr/files/postrm)
endef

$(eval $(call BuildPackage,keen-pbr))
$(eval $(call BuildPackage,keen-pbr-headless))
