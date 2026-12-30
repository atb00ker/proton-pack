# OpenWrt package. Build it with the OpenWrt SDK by linking this directory into
# package/proton-pack; see README.md for building and for installing without the SDK.

include $(TOPDIR)/rules.mk

PKG_NAME:=proton-pack
PKG_VERSION:=0.0.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=

include $(INCLUDE_DIR)/package.mk

define Package/proton-pack
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=VPN
  TITLE:=Proton VPN servers from a Proton Pack broker
  DEPENDS:=+kmod-wireguard +wireguard-tools +jsonfilter +uclient-fetch +coreutils-timeout +ip-full +firewall4 +resolveip +usign
  PKGARCH:=all
endef

define Package/proton-pack/description
  Keeps a WireGuard interface pointed at a Proton VPN server that a Proton Pack
  container hands out: a chosen country or the best server, a new server when
  handshakes stop, optional rotation. The router never signs in to Proton.
endef

define Package/proton-pack/conffiles
/etc/config/proton-pack
endef

define Build/Compile
endef

define Package/proton-pack/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/config $(1)/etc/init.d $(1)/etc/uci-defaults $(1)/etc/hotplug.d/iface
	$(INSTALL_BIN) ./files/proton-pack $(1)/usr/sbin/proton-pack
	$(INSTALL_CONF) ./files/proton-pack.config $(1)/etc/config/proton-pack
	$(INSTALL_BIN) ./files/proton-pack.init $(1)/etc/init.d/proton-pack
	$(INSTALL_BIN) ./files/proton-pack.defaults $(1)/etc/uci-defaults/90-proton-pack
	$(INSTALL_BIN) ./files/proton-pack.iface $(1)/etc/hotplug.d/iface/99-proton-pack
endef

$(eval $(call BuildPackage,proton-pack))
