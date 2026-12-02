#!/bin/bash
# AutoBuild Module by Hyy2001 <https://github.com/Hyy2001X/AutoBuild-Actions-BETA>
# AutoBuild DiyScript -- adapted for aliporcins/AutoBuild-Actions-BETA:
# builds official openwrt-25.12 for x86_64 with the production VM100 package set.
# No credentials are baked into the image; default address is 192.168.2.1
# for x86_64 (main router) and 192.168.2.5 for the AX6000 (2026-11-23
# fixed firmware: the AX6000 build default was .1, colliding with the
# main router; .5 is now the true default, set in Firmware_Diy_Core).

Firmware_Diy_Core() {

	Author=AUTO
	# 作者名称, AUTO: [自动识别]

	Author_URL=AUTO
	# 自定义作者网站或域名, AUTO: [自动识别]

	Default_Flag=AUTO
	# 固件标签 (名称后缀), 适用不同配置文件, AUTO: [自动识别]

	Default_IP="192.168.2.1"
	# 固件 IP 地址 (user decision 2026-11-20: production 192.168.2.1 is
	# now baked in for the x86_64 main router. The AX6000 is overridden
	# to 192.168.2.5 just below -- 2026-11-23 fixed firmware: the .1
	# default collided with the main router and .5 only came from the
	# one-shot 99-firstboot-init. A workflow Tempoary_IP input still
	# overrides this when supplied.)
	# AX6000 (qualcommax) only: production LAN is 192.168.2.5.
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
		Default_IP="192.168.2.5"
	fi

	Default_Title="Powered by AutoBuild-Actions"
	# 固件终端首页显示的额外信息

	Short_Fw_Date=true
	# 简短的固件日期, true: [20210601]; false: [202106012359]

	x86_Full_Images=false
	# 额外上传已检测到的 x86 虚拟磁盘镜像, true: [上传]; false: [不上传]
	# (Both squashfs combined images -- plain + efi -- are shipped via the
	#  patched Process_Fw_Core in AutoBuild_Function.sh regardless of this flag.)

	Fw_MFormat=AUTO
	# 自定义固件格式, AUTO: [自动识别]

	Regex_Skip="packages|buildinfo|sha256sums|manifest|kernel|rootfs|factory|itb|profile|ext4|json"
	# 输出固件时丢弃包含该内容的固件/文件 (ext4 stays out of the Release dir;
	# it remains available in the bin artifact)

	# AX6000 (qualcommax/ipq50xx) only: the xmir-patcher flash flow needs
	# the initramfs-factory.ubi as the temporary firmware, so "factory"
	# must NOT be skipped for this target, and both .bin (sysupgrade)
	# and .ubi (factory) outputs must be collected. Detect via the target
	# line in .config (already copied + defconfig'd by the workflow
	# before this runs). Other targets keep the defaults above.
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
		Regex_Skip="packages|buildinfo|sha256sums|manifest|kernel|rootfs|itb|profile|ext4|json"
		Fw_MFormat="bin ubi"
	fi

	AutoBuild_Features=false
	# 添加 AutoBuild 固件特性, true: [开启]; false: [关闭]
	# (false: no autoupdate app, no banner/profile overrides -- image stays
	#  aligned with the production package set)

	AutoBuild_Features_Patch=false
	AutoBuild_Features_Kconfig=false
}

Firmware_Diy() {

	# External packages, ALL pinned to exact commits (core3 lesson: never float
	# on a moving branch). Runs after feeds install, before make defconfig.
	# luci-app-totp (vendored in this repo, user's own ucode package).
	# Restored on x86_64 2026-11-20 and on AX6000 2026-11-21 (user
	# decisions). It needs no clone here -- BUT it does need copying
	# into the tree: the repo's package/ dir is not the openwrt
	# tree's package/ dir, and nothing else copies it, so make
	# defconfig silently dropped CONFIG_PACKAGE_luci-app-totp and
	# every build so far shipped without TOTP (found 2026-11-18).
	# Gated on the package being selected, not on the target.
	if grep -q "^CONFIG_PACKAGE_luci-app-totp=y" .config 2>/dev/null; then
	cp -a $GITHUB_WORKSPACE/package/luci-app-totp package/luci-app-totp
	[ -d package/luci-app-totp ] || { echo "ERROR: vendored luci-app-totp missing from tree"; exit 1; }
	fi

	# 2026-11-21: AX6000 dropped daed (user decision); only clone/build
	# it when the config selects it. x86_64 and xiaomi_ax6000 (25.12)
	# still select daed and are unaffected.
	if grep -q "^CONFIG_PACKAGE_daed=y" .config 2>/dev/null; then
		# Defensive: official 25.12 feeds ship no daed, but drop any feed copy
		# if one ever appears, so the pinned kenzok8 copy is the only one.
		rm -rf feeds/packages/net/daed feeds/luci/applications/luci-app-daed
	
		# daed (dae + wing) + luci-app-daede UI -- kenzok8, pinned 2026-11-19 (daed 2026.11.18)
		# (switched from QiuSimons after runs 2-5 died in its Build/Prepare:
		# ';'-chained pnpm web build, then missing system Go for go get).
		# kenzok8's daed/Makefile Prepare only unpacks a CI prebuilt tarball
		# (PKG_VERSION 2026.11.18, PKG_HASH ae3f66c6...), no go get / pnpm.
		git clone https://github.com/kenzok8/openwrt-daede /tmp/daed-src
		git -C /tmp/daed-src checkout 519c19312c8719513cf8a07f390ae2a273039eaa
		cp -a /tmp/daed-src/daed package/daed
		cp -a /tmp/daed-src/luci-app-daede package/luci-app-daede
		# luci-app-daede/Makefile:83 installs ../dae/files/dae.config (run 8
		# died on its absence); kenzok8 ships a dae/ dir -- copy it too.
		# Config does not select dae, so it is not built, only referenced.
		cp -a /tmp/daed-src/dae package/dae
		# Fallback only: kenzok8 also ships a vmlinux-btf/ dir, never copied.
		# With kernel BTF enabled (Configs/x86_64) daed's choice stays on the
		# integrated path and this package is not built; it only covers the
		# case where the choice falls to DAED_USE_VMLINUX_BTF.
		cp -a /tmp/daed-src/vmlinux-btf package/vmlinux-btf
		# kenzok8 519c193 (daed 2026.11.18) Build/Prepare hard-requires
		# package/ci/patches/dae-core/0001-keep-protocol-wrappers-in-tcp-relay.patch
		# (DAE_CORE_PATCH_DIR is $(CURDIR)/../ci/patches/dae-core; the
		# '@test -s' guard fails silently -- run 44650072855 died there
		# with no tar error, only make Error 1). The old pin 1eedcafd
		# (2026.10.30) had no such requirement, which is why earlier
		# runs passed. Copy only the patches subtree, not the whole ci/.
		mkdir -p package/ci
		cp -a /tmp/daed-src/ci/patches package/ci/patches
		[ -s package/ci/patches/dae-core/0001-keep-protocol-wrappers-in-tcp-relay.patch ] || { echo "ERROR: daed dae-core patch missing from kenzok8 clone"; exit 1; }
	
		# daed 2026.11.18 requires Go >= 1.27, but the 25.12 feed default is
		# 1.26 (run 6 died on 'go.mod requires go >= 1.27.0'). Point only
		# daed at the feed's versioned 1.27 host toolchain; everything else
		# keeps the default 1.26 it already built fine with in run 6.
		sed -i 's/^PKG_BUILD_DEPENDS:=golang\/host /PKG_BUILD_DEPENDS:=golang1.27\/host /' package/daed/Makefile
	fi # end daed (config-gated)

	# NOTE (2026-11-02, kenzok8 switch): the old fork-local fail-fast patch
	# (Scripts/patch_daed_makefile.py) is NOT applied here -- its anchors
	# (go get / .node_tmp) do not exist in kenzok8's tarball-only Prepare.
	# Applying it would fail this diy step outright. The script file stays
	# in the repo as dead code for now.

	# OpenClash UI (core downloads on first run -- accepted)
	# NOTE (2026-11-04, runs 11+12): full `git clone` of OpenClash
	# stalled twice (80-105 min no output, then fetch-pack disconnect
	# / early EOF, exit 128). Only the pinned commit's tree is used
	# (cp below), so fetch just that commit (depth 1 by SHA) with a
	# codeload-tarball fallback; tree is identical to checking out
	# the same commit from a full clone. Both paths fail fast.
	rm -rf /tmp/openclash-src /tmp/openclash.tar.gz
	git init -q /tmp/openclash-src
	git -C /tmp/openclash-src remote add origin https://github.com/vernesong/OpenClash
	if git -C /tmp/openclash-src fetch -q --depth 1 origin e553e82e01c697aefbe1555261a503f425e00ccd; then
		git -C /tmp/openclash-src checkout -q FETCH_HEAD
	else
		echo "SHA fetch failed, falling back to codeload tarball"
		rm -rf /tmp/openclash-src
		mkdir -p /tmp/openclash-src
		curl -fsSL -o /tmp/openclash.tar.gz https://codeload.github.com/vernesong/OpenClash/tar.gz/e553e82e01c697aefbe1555261a503f425e00ccd
		tar -xzf /tmp/openclash.tar.gz -C /tmp/openclash-src --strip-components=1
	fi
	cp -a /tmp/openclash-src/luci-app-openclash package/luci-app-openclash

	# Lucky UI + binary package (both dirs in the same pinned repo)
	# -- x86_64 (main router) ONLY, restored 2026-11-20 (user
	# decision: main router keeps Lucky). Removed from the AX6000
	# (NSS) config 2026-11-19 (user decision, to make room for the
	# OpenClash Meta core). It is NOT in any official 25.12 feed --
	# the old "packages come from the feeds" comment was wrong, and
	# run 44567316875 shipped without Lucky because defconfig
	# silently dropped the still-selected symbols. Pin 91b50662 is
	# the same as the 11-04 build that shipped Lucky 3.5.0-r1.
	if ! grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
	git clone https://github.com/gdy666/luci-app-lucky /tmp/lucky-src
	git -C /tmp/lucky-src checkout 91b506627c1d81fa323816e3aeafcbde493d03a9
	cp -a /tmp/lucky-src/luci-app-lucky package/luci-app-lucky
	# luci-app-lucky declares +lucky, but only the UI dir was copied --
	# run 9 died at package/install on `lucky (no such package)`. The
	# sibling `lucky` binary package lives in the same pinned repo
	# (prebuilt release tarball, no build work); copy it too. Same
	# class of gap as run 9's dae/ sibling.
	cp -a /tmp/lucky-src/lucky package/lucky
	[ -d package/luci-app-lucky ] || { echo "ERROR: luci-app-lucky missing from tree"; exit 1; }
	[ -d package/lucky ] || { echo "ERROR: lucky missing from tree"; exit 1; }
	fi

	# Disk manager (Lua + luci-compat, which exists in the 25.12 luci feed)
	git clone https://github.com/lisaac/luci-app-diskman /tmp/diskman-src
	git -C /tmp/diskman-src checkout c20df1d4f40d86e32fd919f33122b2a48f8a99b4
	cp -a /tmp/diskman-src/applications/luci-app-diskman package/luci-app-diskman

	# RAM-free (JS) -- only when selected (removed from AX6000 2026-11-21,
	# user decision; x86_64 still selects it, so the clone stays guarded,
	# not deleted).
	if grep -q "^CONFIG_PACKAGE_luci-app-ramfree=y" .config 2>/dev/null; then
	git clone https://github.com/sbwml/luci-app-ramfree /tmp/ramfree-src
	git -C /tmp/ramfree-src checkout 54dc42ded2e19f2f191b3ee54ac952f9d4acc8f4
	cp -a /tmp/ramfree-src package/luci-app-ramfree
	fi

	# OTA REMOVED 2026-11-19 (user decision): no clone, no copy;
	# Config no longer selects CONFIG_PACKAGE_luci-app-ota.

	# Scheduled reboot (2026-11-21: only when selected -- removed from
	# AX6000, user decision; x86_64 still selects it, so the block stays
	# guarded, not deleted).
	if grep -q "^CONFIG_PACKAGE_luci-app-autoreboot=y" .config 2>/dev/null; then
	# Scheduled reboot UI (Lua; f8q8's Makefile is package.mk-based
	# with an explicit install section -- it installs ./files/root/
	# directly, so unlike Wenjw28's luci.mk version there is NO
	# files/-ignored-by-luci.mk trap and NO restructure is needed.
	# ROOT CAUSE of the old +cron drop (2026-11-18, runs 44179668449
	# + 44237725082): Wenjw28's LUCI_DEPENDS named `+cron`, which is
	# not a package in OpenWrt main; an unsatisfiable dep makes the
	# symbol unselectable and defconfig drops the =y line silently.
	# f8q8's Makefile names NO deps at all, so instead of a sed we
	# ADD the deps the Lua UI needs on ucode LuCI: +luci-base (the
	# framework) + +luci-compat (Lua compat shim). Fail fast if the
	# insert does not apply. (Upstream source change 2026-11-21:
	# Wenjw28/luci-app-autoreboot is gone -- GitHub API 404, and git
	# ls-remote reproduces the runner's auth-prompt failure, which
	# killed run 44875269339 at the clone step. f8q8's repo is the
	# same package lineage: zxl78585's fork, renamed/transferred to
	# f8q8; the 4 files and the cron-reboot logic are identical,
	# only the files/ level differs (files/root/... vs files/...).
	# Pinned to its only commit d211e56, 2017-09-22.)
	git clone https://github.com/f8q8/luci-app-autoreboot /tmp/autoreboot-src
	git -C /tmp/autoreboot-src checkout d211e5681093967015bf87167fd54a09f0727f3e
	cp -a /tmp/autoreboot-src package/luci-app-autoreboot
	# f8q8 ships the same 4 files under files/root/ (not files/).
	# Fail fast if the layout changes (pinned commit d211e56 has
	# exactly these 4 files).
	[ "$(find package/luci-app-autoreboot/files -type f | wc -l)" -eq 4 ] || { echo "ERROR: autoreboot files/ layout changed (expected exactly 4 files)"; exit 1; }
	for f in root/etc/config/autoreboot root/etc/init.d/autoreboot root/usr/lib/lua/luci/controller/autoreboot.lua root/usr/lib/lua/luci/model/cbi/autoreboot.lua; do
		[ -f "package/luci-app-autoreboot/files/$f" ] || { echo "ERROR: autoreboot file missing: files/$f"; exit 1; }
	done
	# init script arrives 644 from git; INSTALL_BIN makes it 755 at
	# install time, but keep it executable in the tree too.
	chmod 755 package/luci-app-autoreboot/files/root/etc/init.d/autoreboot
	[ -x package/luci-app-autoreboot/files/root/etc/init.d/autoreboot ] || { echo "ERROR: autoreboot init script not executable"; exit 1; }
	# Default OFF (2026-11-23 fixed firmware): the package ships
	# enable='1' (05:00 daily reboot); the 2026-11-23 incident was a
	# 05:00 reboot on a device whose config had just been lost. The
	# package stays (user wants it), the schedule stays OFF until the
	# user turns it on in LuCI. The init script removes any reboot
	# cron line when disabled, so no crontab change is needed.
	sed -i "s/option enable '1'/option enable '0'/" package/luci-app-autoreboot/files/root/etc/config/autoreboot
	grep -q "option enable '0'" package/luci-app-autoreboot/files/root/etc/config/autoreboot || { echo "ERROR: autoreboot default enable=0 did not apply"; exit 1; }
	if grep -q "option enable '1'" package/luci-app-autoreboot/files/root/etc/config/autoreboot; then echo "ERROR: autoreboot config still contains enable '1'"; exit 1; fi
	# Deps the Lua UI needs on ucode LuCI (see comment above).
	sed -i 's|^\tPKGARCH:=all$|\tDEPENDS:=+luci-base +luci-compat\n\tPKGARCH:=all|' package/luci-app-autoreboot/Makefile
	grep -q "DEPENDS:=+luci-base +luci-compat" package/luci-app-autoreboot/Makefile || { echo "ERROR: autoreboot DEPENDS fix did not apply"; exit 1; }
	if grep -q "DEPENDS:=.*+cron" package/luci-app-autoreboot/Makefile; then echo "ERROR: autoreboot Makefile references +cron"; exit 1; fi
	# scan.mk only discovers a package whose OWN Makefile contains a
	# literal "call $(BuildPackage...)" line; f8q8's Makefile already
	# ends with $(eval $(call BuildPackage,luci-app-autoreboot)), so
	# no append is needed -- just fail fast if the line is absent.
	grep -q 'call BuildPackage' package/luci-app-autoreboot/Makefile || { echo "ERROR: autoreboot BuildPackage line missing"; exit 1; }

	# Scheduled reboot UI text (2026-11-19, user decision): f8q8's
	# menu name is already Chinese ("定时重启"); its description is
	# the generic "配置定时重启。" with no wrong hardware/branch
	# name. Keep the menu-name fix as a no-op guard (it still fixes
	# an upstream revert to English), and put the device name into
	# the description. Fail fast if either sed does not match.
	sed -i 's/_("Scheduled Reboot")/_("定时重启")/' package/luci-app-autoreboot/files/root/usr/lib/lua/luci/controller/autoreboot.lua
	grep -q '_("定时重启")' package/luci-app-autoreboot/files/root/usr/lib/lua/luci/controller/autoreboot.lua || { echo "ERROR: autoreboot menu name fix did not apply"; exit 1; }
	if grep -q 'Scheduled Reboot' package/luci-app-autoreboot/files/root/usr/lib/lua/luci/controller/autoreboot.lua; then echo "ERROR: autoreboot controller still contains Scheduled Reboot"; exit 1; fi
	# Description names the device: AX6000 (NSS fork) keeps its device
	# name; x86_64 (main router) and other targets get generic text.
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
		sed -i 's|配置定时重启。|小米 AX6000 定时重启插件。|' package/luci-app-autoreboot/files/root/usr/lib/lua/luci/model/cbi/autoreboot.lua
		grep -q '小米 AX6000 定时重启插件' package/luci-app-autoreboot/files/root/usr/lib/lua/luci/model/cbi/autoreboot.lua || { echo "ERROR: autoreboot description fix did not apply"; exit 1; }
	else
		sed -i 's|配置定时重启。|定时重启插件|' package/luci-app-autoreboot/files/root/usr/lib/lua/luci/model/cbi/autoreboot.lua
		grep -q '定时重启插件' package/luci-app-autoreboot/files/root/usr/lib/lua/luci/model/cbi/autoreboot.lua || { echo "ERROR: autoreboot description fix did not apply"; exit 1; }
	fi
	if grep -q 'MT7987A' package/luci-app-autoreboot/files/root/usr/lib/lua/luci/model/cbi/autoreboot.lua; then echo "ERROR: autoreboot CBI still contains MT7987A"; exit 1; fi
	fi # end autoreboot (guarded: only when selected)

	# cloudflared: NOT cloned here (it comes from the feeds). It was
	# removed from the AX6000 (NSS) config 2026-11-19 (user decision,
	# to make room for the OpenClash Meta core), restored 2026-11-21,
	# and removed again 2026-11-21 (user decision: tunnel runs on the
	# main router, not the AX6000 AP). Configs/x86_64 (main router)
	# still selects CONFIG_PACKAGE_cloudflared per user decision
	# 2026-11-20 (kept as-is).

	# Mount Points + Plugins menu entries (2026-11-19, mounts-fix +
	# plugins-hide, user decision) -- AX6000 (qualcommax) ONLY.
	# This build deletes block-mount (AX6000 has no USB port), so
	# /sbin/block is gone and the LuCI Mount Points page
	# (admin/system/mounts) fails when opened; and the Plugins page
	# (admin/system/plugins) is unused clutter. x86_64 (main router)
	# HAS USB + block-mount, so Mount Points stays and the Plugins
	# page is left alone; the 25.12 feed menu entry count also
	# differs from the NSS 15, so the check below would fail there.
	# Hide both menu entries via the standard buildroot files/
	# overlay (same role as ImageBuilder FILES= for the AX3000T
	# oc48007 fix): files/ is copied into the target rootfs after
	# package files, so it overrides luci-mod-system's menu JSON.
	# The overlay is vendored at Files-ax6000/ and derived from the
	# NSS tree's own menu file (15 entries) by deleting ONLY the
	# mounts and plugins blocks -- do NOT reuse the AX3000T 12-entry
	# file, the 24.10 menu lacks the pwpolicy entry the NSS menu has.
	# Fail fast if the feed file drifts (upstream restructuring must
	# abort here, not ship a stale menu).
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
	mkdir -p files/usr/share/luci/menu.d
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/usr/share/luci/menu.d/luci-mod-system.json" files/usr/share/luci/menu.d/luci-mod-system.json
	[ -f files/usr/share/luci/menu.d/luci-mod-system.json ] || { echo "ERROR: mounts menu overlay missing from tree files/"; exit 1; }
	FEED_MENU=$(find feeds -path '*luci-mod-system*menu.d/luci-mod-system.json' -type f 2>/dev/null)
	[ "$(printf '%s' "$FEED_MENU" | grep -c .)" -eq 1 ] || { echo "ERROR: expected exactly 1 luci-mod-system menu file under feeds, got: $FEED_MENU"; exit 1; }
	python3 - "$FEED_MENU" files/usr/share/luci/menu.d/luci-mod-system.json <<'PYEOF'
import json, sys
feed_path, overlay_path = sys.argv[1], sys.argv[2]
with open(feed_path) as f:
    feed = json.load(f)
with open(overlay_path) as f:
    overlay = json.load(f)
assert 'admin/system/mounts' in feed, 'feed menu has no mounts entry (upstream changed?)'
assert 'admin/system/plugins' in feed, 'feed menu has no plugins entry (upstream changed?)'
assert len(feed) == 15, 'feed menu entry count changed: %d (expected 15)' % len(feed)
expected = {k: v for k, v in feed.items() if k not in ('admin/system/mounts', 'admin/system/plugins')}
assert overlay == expected, 'overlay is not exactly feed-minus-mounts-minus-plugins (upstream drift?)'
assert len(overlay) == 13, 'overlay entry count: %d (expected 13)' % len(overlay)
blob = open(overlay_path, 'rb').read()
assert b'mounts' not in blob and b'/sbin/block' not in blob and b'plugins' not in blob, 'overlay still mentions mounts, plugins or /sbin/block'
print('menu overlay check OK: feed 15 entries -> overlay 13, mounts + plugins + /sbin/block gone')
PYEOF
	fi # end AX6000-only menu overlay

	# LED night-off timer + default timezone (2026-11-19, user request)
	# -- AX6000 (qualcommax) ONLY. Bake the LED scripts/crontab and
	# first-boot scripts into the image via the standard buildroot
	# files/ overlay (same mechanism as the mounts menu fix above).
	# files/ is copied into the target rootfs after package files.
	# No credentials here: the LED scripts only write LED brightness
	# nodes, the crontab only schedules them, 99-set-timezone only
	# sets timezone/zonename (the build default is now CST-8 too),
	# and 99-firstboot-init is a safety net that fixes the LAN to
	# 192.168.2.5 (AP mode) + hostname to ax6000 + LAN gateway/DNS +
	# DHCP ignore + WAN to DHCP + sing-box off, only if they are
	# somehow still at router-mode defaults; it exits without
	# touching anything when settings were preserved. x86_64
	# (main router) has no such LED
	# nodes and its timezone is already set via config, so this whole
	# block is skipped there to keep the image identical to the
	# current one.
	# Fail fast if any vendored file is missing or its content drifts.
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
	mkdir -p files/root files/etc/crontabs files/etc/uci-defaults files/etc/config
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/root/led-night.sh" files/root/led-night.sh
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/root/led-day.sh" files/root/led-day.sh
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/crontabs/root" files/etc/crontabs/root
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/uci-defaults/99-set-timezone" files/etc/uci-defaults/99-set-timezone
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/uci-defaults/99-firstboot-init" files/etc/uci-defaults/99-firstboot-init
	# (2026-11-25 v5) dnsmasq default-upstream fallback: 223.5.5.5 +
	# 223.6.6.6 as plain-DNS upstreams so foreign domains still resolve
	# when DoH (or the main router's DNS) is dead -- the 2026-11-25
	# main-router root cause (apple.com/google.com timeout -> iPhone
	# captive check fails -> WiFi drops). No per-domain lines touched.
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/uci-defaults/99-dns-fallback" files/etc/uci-defaults/99-dns-fallback
	# Roaming (2026-12-02): 802.11r/k/v uci-defaults + usteer band-steering
	# config. 99-roaming enforces the roaming options at first boot (covers
	# a sysupgrade that preserves the old wireless config); the static
	# wireless file above already has them baked in.
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/uci-defaults/99-roaming" files/etc/uci-defaults/99-roaming
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/config/usteer" files/etc/config/usteer
	# LuCI status patch (2026-12-02): System table Temperature + CPU
	# frequency rows (upstream Master has neither; the 24.10 rows came
	# from ImmortalWrt autocore, which this image does not ship).
	# The JS reads sysfs via the fs RPC; the ACL grants the reads.
	mkdir -p files/www/luci-static/resources/view/status/include files/usr/share/rpcd/acl.d
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/www/luci-static/resources/view/status/include/10_system.js" files/www/luci-static/resources/view/status/include/10_system.js
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/usr/share/rpcd/acl.d/luci-mod-status-temp-cpufreq.json" files/usr/share/rpcd/acl.d/luci-mod-status-temp-cpufreq.json
	# Static wireless (psk2, NO key -- password entered in LuCI after flashing).
	# (2026-11-21: the disabled-by-default WARP WireGuard interface and the
	# pbr split-tunnel config + China-list user file were removed with
	# WireGuard/pbr -- AX6000 is a pure AP now.)
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/config/wireless" files/etc/config/wireless
	chmod 755 files/root/led-night.sh files/root/led-day.sh files/etc/uci-defaults/99-set-timezone files/etc/uci-defaults/99-firstboot-init files/etc/uci-defaults/99-dns-fallback files/etc/uci-defaults/99-roaming
	for f in root/led-night.sh root/led-day.sh etc/crontabs/root etc/uci-defaults/99-set-timezone etc/uci-defaults/99-firstboot-init etc/uci-defaults/99-dns-fallback etc/uci-defaults/99-roaming etc/config/usteer etc/config/wireless www/luci-static/resources/view/status/include/10_system.js usr/share/rpcd/acl.d/luci-mod-status-temp-cpufreq.json; do
		[ -f "files/$f" ] || { echo "ERROR: LED/timezone overlay missing from tree files/: $f"; exit 1; }
	done
	[ -x files/root/led-night.sh ] || { echo "ERROR: led-night.sh not executable in tree files/"; exit 1; }
	[ -x files/root/led-day.sh ] || { echo "ERROR: led-day.sh not executable in tree files/"; exit 1; }
	[ -x files/etc/uci-defaults/99-set-timezone ] || { echo "ERROR: 99-set-timezone not executable in tree files/"; exit 1; }
	[ -x files/etc/uci-defaults/99-firstboot-init ] || { echo "ERROR: 99-firstboot-init not executable in tree files/"; exit 1; }
	[ -x files/etc/uci-defaults/99-dns-fallback ] || { echo "ERROR: 99-dns-fallback not executable in tree files/"; exit 1; }
	[ "$(wc -l < files/root/led-night.sh)" -eq 7 ] || { echo "ERROR: led-night.sh line count changed (expected 7)"; exit 1; }
	[ "$(wc -l < files/root/led-day.sh)" -eq 2 ] || { echo "ERROR: led-day.sh line count changed (expected 2)"; exit 1; }
	[ "$(wc -l < files/etc/crontabs/root)" -eq 3 ] || { echo "ERROR: crontab line count changed (expected 3)"; exit 1; }
	grep -Fq "0 22 * * * /root/led-night.sh" files/etc/crontabs/root || { echo "ERROR: crontab missing 22:00 night line"; exit 1; }
	grep -Fq "0 7 * * * /root/led-day.sh" files/etc/crontabs/root || { echo "ERROR: crontab missing 07:00 day line"; exit 1; }
	grep -Fq "0 4 * * * lua /etc/sing-box/sub-refresh-cron.lua" files/etc/crontabs/root || { echo "ERROR: crontab missing 04:00 sub-refresh line"; exit 1; }
	grep -q "blue:power" files/root/led-night.sh || { echo "ERROR: led-night.sh missing blue:power"; exit 1; }
	grep -q "blue:power" files/root/led-day.sh || { echo "ERROR: led-day.sh missing blue:power"; exit 1; }
	grep -q "timezone='CST-8'" files/etc/uci-defaults/99-set-timezone || { echo "ERROR: timezone script missing CST-8"; exit 1; }
	grep -q "zonename='Asia/Shanghai'" files/etc/uci-defaults/99-set-timezone || { echo "ERROR: timezone script missing Asia/Shanghai"; exit 1; }
	grep -q "uci commit system" files/etc/uci-defaults/99-set-timezone || { echo "ERROR: timezone script missing uci commit"; exit 1; }
	grep -q "192.168.2.5" files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init missing AP LAN 192.168.2.5"; exit 1; }
	grep -Fq "network.lan.gateway='192.168.2.1'" files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init missing LAN gateway 192.168.2.1"; exit 1; }
	grep -Fq "network.lan.dns='192.168.2.1'" files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init missing LAN DNS 192.168.2.1"; exit 1; }
	grep -Fq "dhcp.lan.ignore='1'" files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init missing DHCP ignore=1"; exit 1; }
	! grep -q "proto='pppoe'" files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init must not set WAN PPPoE (AP mode)"; exit 1; }
	! grep -q "network.wan.username='" files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init must not set a WAN username"; exit 1; }
	! grep -q "network.wan.password='" files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init must not set a WAN password"; exit 1; }
	! grep -q "192.168.2.209" files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init still contains old LAN 192.168.2.209"; exit 1; }
	grep -q "hostname='ax6000'" files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init missing hostname ax6000"; exit 1; }
	grep -Fq '"$LAN_IP" = "192.168.2.1"' files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init missing router-LAN guard (LAN 192.168.2.1)"; exit 1; }
	grep -Fq "sing-box.main.enabled='0'" files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init missing sing-box off safety net"; exit 1; }
	grep -q "rm -f /overlay/sysupgrade.tgz" files/etc/uci-defaults/99-firstboot-init || { echo "ERROR: firstboot-init missing sysupgrade.tgz cleanup"; exit 1; }
	grep -Fq "223.5.5.5" files/etc/uci-defaults/99-dns-fallback || { echo "ERROR: 99-dns-fallback missing 223.5.5.5"; exit 1; }
	grep -Fq "223.6.6.6" files/etc/uci-defaults/99-dns-fallback || { echo "ERROR: 99-dns-fallback missing 223.6.6.6"; exit 1; }
	grep -Fq "uci commit dhcp" files/etc/uci-defaults/99-dns-fallback || { echo "ERROR: 99-dns-fallback missing uci commit dhcp"; exit 1; }
	sh -n files/etc/uci-defaults/99-dns-fallback || { echo "ERROR: 99-dns-fallback fails shell syntax check"; exit 1; }
	# Roaming (2026-12-02): 99-roaming + usteer config content checks.
	grep -q "ieee80211r" files/etc/uci-defaults/99-roaming || { echo "ERROR: 99-roaming missing ieee80211r"; exit 1; }
	sh -n files/etc/uci-defaults/99-roaming || { echo "ERROR: 99-roaming fails shell syntax check"; exit 1; }
	grep -Fq "list ssid_list 'AX6000'" files/etc/config/usteer || { echo "ERROR: usteer config missing ssid_list AX6000"; exit 1; }
	grep -q "option enabled '1'" files/etc/config/usteer || { echo "ERROR: usteer config missing enabled=1"; exit 1; }
	# LuCI status patch (2026-12-02): Temperature + CPU frequency rows.
	grep -q "CPU frequency" files/www/luci-static/resources/view/status/include/10_system.js || { echo "ERROR: 10_system.js missing CPU frequency row"; exit 1; }
	grep -q "scaling_cur_freq" files/www/luci-static/resources/view/status/include/10_system.js || { echo "ERROR: 10_system.js missing scaling_cur_freq"; exit 1; }
	grep -q "thermal_zone" files/www/luci-static/resources/view/status/include/10_system.js || { echo "ERROR: 10_system.js missing thermal_zone"; exit 1; }
	python3 -c "import json; json.load(open('files/usr/share/rpcd/acl.d/luci-mod-status-temp-cpufreq.json'))" || { echo "ERROR: temp-cpufreq ACL is not valid JSON"; exit 1; }
	grep -q "scaling_cur_freq" files/usr/share/rpcd/acl.d/luci-mod-status-temp-cpufreq.json || { echo "ERROR: temp-cpufreq ACL missing scaling_cur_freq"; exit 1; }
	# NTP (2026-12-02): the three China servers must be in 99-set-timezone.
	grep -q "ntp.tencent.com" files/etc/uci-defaults/99-set-timezone || { echo "ERROR: 99-set-timezone missing NTP ntp.tencent.com"; exit 1; }
	grep -q "ntp1.aliyun.com" files/etc/uci-defaults/99-set-timezone || { echo "ERROR: 99-set-timezone missing NTP ntp1.aliyun.com"; exit 1; }
	grep -q "ntp.ntsc.ac.cn" files/etc/uci-defaults/99-set-timezone || { echo "ERROR: 99-set-timezone missing NTP ntp.ntsc.ac.cn"; exit 1; }
	# Static wireless: ONE shared SSID 'AX6000' on all three radios
	# (2026-12-02: merged from '5G-36'/'2.4G'/'5G-149' so 802.11r +
	# usteer work across bands), channels 36/11/149, psk2, NO key line,
	# 802.11r/k/v options baked in (also enforced by 99-roaming).
	grep -q "option ssid 'AX6000'" files/etc/config/wireless || { echo "ERROR: wireless missing SSID AX6000"; exit 1; }
	[ "$(grep -c "option ssid 'AX6000'" files/etc/config/wireless)" -eq 3 ] || { echo "ERROR: wireless must have SSID AX6000 on all 3 radios"; exit 1; }
	! grep -q "option ssid '5G-36'\|option ssid '2.4G'\|option ssid '5G-149'" files/etc/config/wireless || { echo "ERROR: wireless still has per-radio SSID"; exit 1; }
	grep -q "option channel '36'" files/etc/config/wireless || { echo "ERROR: wireless missing channel 36"; exit 1; }
	grep -q "option channel '11'" files/etc/config/wireless || { echo "ERROR: wireless missing channel 11"; exit 1; }
	grep -q "option channel '149'" files/etc/config/wireless || { echo "ERROR: wireless missing channel 149"; exit 1; }
	grep -q "option encryption 'psk2'" files/etc/config/wireless || { echo "ERROR: wireless missing psk2"; exit 1; }
	grep -q "option ieee80211r '1'" files/etc/config/wireless || { echo "ERROR: wireless missing ieee80211r"; exit 1; }
	grep -q "option mobility_domain '3b58'" files/etc/config/wireless || { echo "ERROR: wireless missing mobility_domain 3b58"; exit 1; }
	grep -q "option bss_transition '1'" files/etc/config/wireless || { echo "ERROR: wireless missing bss_transition"; exit 1; }
	! grep -q "option key" files/etc/config/wireless || { echo "ERROR: wireless contains a key line (password must never enter firmware)"; exit 1; }
	echo "LED/timezone overlay check OK: 6 files in tree files/, scripts executable, content verified"
	fi # end AX6000-only LED/timezone overlay

	# Build defaults: LAN 192.168.2.5 + hostname ax6000 + timezone
	# CST-8 (2026-11-23 fixed firmware) -- AX6000 (qualcommax) ONLY.
	# The build default LAN was 192.168.2.1 (collides with the main
	# router; .5 only came from the one-shot 99-firstboot-init) and
	# the build default timezone was GMT0/UTC with hostname OpenWrt.
	# Bake the production values into config_generate itself so a
	# factory reset comes up at .5 / ax6000 / CST-8 without relying
	# on any first-boot script (99-firstboot-init + 99-set-timezone
	# stay as safety nets). The framework's Default_IP sed (which
	# replaces 192.168.1.1 with Default_IP) runs independently and
	# does not touch these lines; Tempoary_IP/HOSTNAME workflow
	# inputs still override when supplied. Fail fast if the NSS
	# tree's config_generate drifts.
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
	CG_FILE="package/base-files/files/bin/config_generate"
	[ -f "$CG_FILE" ] || { echo "ERROR: config_generate missing from tree: $CG_FILE"; exit 1; }
	grep -qF "set system.@system[-1].timezone='GMT0'" "$CG_FILE" || { echo "ERROR: config_generate timezone default changed (expected GMT0)"; exit 1; }
	grep -qF "set system.@system[-1].zonename='UTC'" "$CG_FILE" || { echo "ERROR: config_generate zonename default changed (expected UTC)"; exit 1; }
	# Hostname may ALREADY be ax6000 here: Firmware_Diy_Main runs BEFORE
	# this block and applies the workflow's Tempoary_HOSTNAME=ax6000 first
	# (run 45086622364, job log 10035). Accept either state; the sed below
	# is a no-op when it is already ax6000.
	(grep -qF "set system.@system[-1].hostname='OpenWrt'" "$CG_FILE" || grep -qF "set system.@system[-1].hostname='ax6000'" "$CG_FILE") || { echo "ERROR: config_generate hostname default changed (expected OpenWrt or ax6000)"; exit 1; }
	sed -i "s/set system.@system\[-1\].timezone='GMT0'/set system.@system[-1].timezone='CST-8'/" "$CG_FILE"
	sed -i "s/set system.@system\[-1\].zonename='UTC'/set system.@system[-1].zonename='Asia\/Shanghai'/" "$CG_FILE"
	sed -i "s/set system.@system\[-1\].hostname='OpenWrt'/set system.@system[-1].hostname='ax6000'/" "$CG_FILE"
	grep -qF "set system.@system[-1].timezone='CST-8'" "$CG_FILE" || { echo "ERROR: config_generate timezone=CST-8 did not apply"; exit 1; }
	grep -qF "set system.@system[-1].zonename='Asia/Shanghai'" "$CG_FILE" || { echo "ERROR: config_generate zonename=Asia/Shanghai did not apply"; exit 1; }
	grep -qF "set system.@system[-1].hostname='ax6000'" "$CG_FILE" || { echo "ERROR: config_generate hostname=ax6000 did not apply"; exit 1; }
	if grep -qF "timezone='GMT0'" "$CG_FILE"; then echo "ERROR: config_generate still contains GMT0"; exit 1; fi
	if grep -qF "zonename='UTC'" "$CG_FILE"; then echo "ERROR: config_generate still contains zonename UTC"; exit 1; fi
	echo "config_generate defaults OK: LAN via Default_IP, hostname ax6000, timezone CST-8 / Asia/Shanghai"
	fi # end AX6000-only build defaults (config_generate)

	# sysupgrade backup + leftover cleanup (2026-11-23 fixed firmware)
	# -- AX6000 (qualcommax) ONLY. Two parts:
	# (a) /etc/sysupgrade.conf + the OpenClash keep.d override: add
	#     the user configs no keep.d entry or package conffile covers
	#     (/etc/openclash/config/*.yaml + /etc/sing-box/config.json)
	#     so "keep settings" preserves them. The 57MB clash_meta
	#     binary + 10MB GeoSite.dat are baked into the image / are
	#     re-downloaded and are NOT in the backup.
	#     (2026-11-25 v3: the old "/etc/openclash/config/" dir line
	#     plus the package's own "/etc/openclash/" keep.d entry
	#     together dragged ~11.5MB into the backup tar; on 22MB free
	#     RAM the save stage hung ~10 min and the v2 flash died
	#     before writing. Both lists now name small files only --
	#     the keep.d override replaces the package's whole-dir entry
	#     via the files/ overlay, which is copied after package
	#     files and therefore wins.)
	# (b) /etc/init.d/sysupgrade-cleanup (+ rc.d symlink): delete
	#     /overlay/sysupgrade.tgz on EVERY boot. OpenWrt's NAND
	#     sysupgrade moves the backup tarball to the rootfs_data
	#     volume and never deletes it after restore; the one-shot
	#     99-firstboot-init delete only covers the first flash.
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
	mkdir -p files/etc files/etc/init.d files/etc/rc.d files/lib/upgrade/keep.d
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/sysupgrade.conf" files/etc/sysupgrade.conf
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/init.d/sysupgrade-cleanup" files/etc/init.d/sysupgrade-cleanup
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/lib/upgrade/keep.d/luci-app-openclash" files/lib/upgrade/keep.d/luci-app-openclash
	# (2026-11-25 v5) zz-fix-openclash-keepd: the OpenClash package's
	# first-boot script /etc/uci-defaults/luci-openclash lines 38-40
	# unconditionally rewrite /lib/upgrade/keep.d/luci-app-openclash
	# back to the whole-dir default, undoing the slim keep.d above
	# (v3 live system: backup ballooned to 4.2MB again). This
	# uci-defaults script sorts after "luci-openclash" ("zz-...") so it
	# runs after the package overwrite and restores the slim version
	# from the ROM copy (/rom/lib/upgrade/keep.d/luci-app-openclash).
	mkdir -p files/etc/uci-defaults
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/uci-defaults/zz-fix-openclash-keepd" files/etc/uci-defaults/zz-fix-openclash-keepd
	chmod 755 files/etc/uci-defaults/zz-fix-openclash-keepd
	# The rc.d symlink is GENERATED here, not vendored in the repo:
	# the git-data API push used for this repo cannot carry symlinks,
	# so there is no Files-ax6000/etc/rc.d/ in git. ln -sf creates
	# the same symlink the buildroot files/ overlay would have copied.
	ln -sf ../init.d/sysupgrade-cleanup files/etc/rc.d/S99sysupgrade-cleanup
	chmod 755 files/etc/init.d/sysupgrade-cleanup
	[ -f files/etc/sysupgrade.conf ] || { echo "ERROR: sysupgrade.conf missing from tree files/"; exit 1; }
	[ -f files/etc/init.d/sysupgrade-cleanup ] || { echo "ERROR: sysupgrade-cleanup init missing from tree files/"; exit 1; }
	[ -x files/etc/init.d/sysupgrade-cleanup ] || { echo "ERROR: sysupgrade-cleanup init not executable in tree files/"; exit 1; }
	[ -L files/etc/rc.d/S99sysupgrade-cleanup ] || { echo "ERROR: S99sysupgrade-cleanup is not a symlink in tree files/"; exit 1; }
	[ "$(readlink files/etc/rc.d/S99sysupgrade-cleanup)" = "../init.d/sysupgrade-cleanup" ] || { echo "ERROR: S99sysupgrade-cleanup symlink target wrong"; exit 1; }
	grep -Fq '/etc/openclash/config/*.yaml' files/etc/sysupgrade.conf || { echo "ERROR: sysupgrade.conf missing /etc/openclash/config/*.yaml"; exit 1; }
	grep -q "^/etc/sing-box/config.json$" files/etc/sysupgrade.conf || { echo "ERROR: sysupgrade.conf missing /etc/sing-box/config.json"; exit 1; }
	! grep -q "^/etc/openclash/config/$" files/etc/sysupgrade.conf || { echo "ERROR: sysupgrade.conf must not list bare /etc/openclash/config/ dir (use the *.yaml glob)"; exit 1; }
	! grep -q "^/etc/openclash/$" files/etc/sysupgrade.conf || { echo "ERROR: sysupgrade.conf must not list bare /etc/openclash/ (57MB binary)"; exit 1; }
	[ -f files/lib/upgrade/keep.d/luci-app-openclash ] || { echo "ERROR: openclash keep.d override missing from tree files/"; exit 1; }
	! grep -q "^/etc/openclash/$" files/lib/upgrade/keep.d/luci-app-openclash || { echo "ERROR: openclash keep.d must not list bare /etc/openclash/ (10MB GeoSite.dat)"; exit 1; }
	! grep -v '^#' files/lib/upgrade/keep.d/luci-app-openclash | grep -q "GeoSite" || { echo "ERROR: openclash keep.d must not list GeoSite.dat"; exit 1; }
	! grep -v '^#' files/lib/upgrade/keep.d/luci-app-openclash | grep -q "clash_meta" || { echo "ERROR: openclash keep.d must not list clash_meta"; exit 1; }
	grep -Fq '/etc/openclash/config/*.yaml' files/lib/upgrade/keep.d/luci-app-openclash || { echo "ERROR: openclash keep.d missing config/*.yaml"; exit 1; }
	grep -Fq '/etc/openclash/custom/' files/lib/upgrade/keep.d/luci-app-openclash || { echo "ERROR: openclash keep.d missing custom/"; exit 1; }
	grep -Fq '/etc/openclash/overwrite/' files/lib/upgrade/keep.d/luci-app-openclash || { echo "ERROR: openclash keep.d missing overwrite/"; exit 1; }
	[ -f files/etc/uci-defaults/zz-fix-openclash-keepd ] || { echo "ERROR: zz-fix-openclash-keepd missing from tree files/"; exit 1; }
	[ -x files/etc/uci-defaults/zz-fix-openclash-keepd ] || { echo "ERROR: zz-fix-openclash-keepd not executable in tree files/"; exit 1; }
	grep -Fq '/rom/lib/upgrade/keep.d/luci-app-openclash' files/etc/uci-defaults/zz-fix-openclash-keepd || { echo "ERROR: zz-fix-openclash-keepd must restore keep.d from /rom"; exit 1; }
	sh -n files/etc/uci-defaults/zz-fix-openclash-keepd || { echo "ERROR: zz-fix-openclash-keepd fails shell syntax check"; exit 1; }
	grep -q "rm -f /overlay/sysupgrade.tgz" files/etc/init.d/sysupgrade-cleanup || { echo "ERROR: sysupgrade-cleanup missing rm /overlay/sysupgrade.tgz"; exit 1; }
	grep -q "^START=99$" files/etc/init.d/sysupgrade-cleanup || { echo "ERROR: sysupgrade-cleanup missing START=99"; exit 1; }
	sh -n files/etc/init.d/sysupgrade-cleanup || { echo "ERROR: sysupgrade-cleanup fails shell syntax check"; exit 1; }
	echo "sysupgrade backup+cleanup check OK: sysupgrade.conf + openclash keep.d override + cleanup init + rc.d symlink in tree files/"
	# ath11k WiFi calibration (2026-11-29 AP build) -- AX6000
	# (qualcommax) ONLY: bake the two calibration files from the
	# live box into the image so WiFi comes up even if the files
	# are not regenerated at boot (whether they self-generate is
	# undetermined; the live files are per-device and belong to
	# this exact box). 131,072 B each, SHA256-verified below.
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
	mkdir -p files/lib/firmware/ath11k/IPQ5018/hw1.0 files/lib/firmware/ath11k/QCN9074/hw1.0
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/lib/firmware/ath11k/IPQ5018/hw1.0/cal-ahb-c000000.wifi.bin" files/lib/firmware/ath11k/IPQ5018/hw1.0/cal-ahb-c000000.wifi.bin
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/lib/firmware/ath11k/QCN9074/hw1.0/cal-pci-0000:01:00.0.bin" files/lib/firmware/ath11k/QCN9074/hw1.0/cal-pci-0000:01:00.0.bin
	[ "$(stat -c%s files/lib/firmware/ath11k/IPQ5018/hw1.0/cal-ahb-c000000.wifi.bin)" -eq 131072 ] || { echo "ERROR: IPQ5018 cal file size changed (expected 131072)"; exit 1; }
	[ "$(stat -c%s files/lib/firmware/ath11k/QCN9074/hw1.0/cal-pci-0000:01:00.0.bin)" -eq 131072 ] || { echo "ERROR: QCN9074 cal file size changed (expected 131072)"; exit 1; }
	[ "$(sha256sum files/lib/firmware/ath11k/IPQ5018/hw1.0/cal-ahb-c000000.wifi.bin | cut -d' ' -f1)" = "35876654e265d82a5d08e335593e85de380ff2a3283361a6369763adcf269ec1" ] || { echo "ERROR: IPQ5018 cal file SHA256 mismatch"; exit 1; }
	[ "$(sha256sum files/lib/firmware/ath11k/QCN9074/hw1.0/cal-pci-0000:01:00.0.bin | cut -d' ' -f1)" = "4bf9681943ec711be3a9bdbb9362f3e5a1a47dd9969bd7fde11868f9ac9a3977" ] || { echo "ERROR: QCN9074 cal file SHA256 mismatch"; exit 1; }
	echo "ath11k calibration check OK: 2 files in tree files/, 131072 B each, SHA256 verified"
	fi # end AX6000-only ath11k calibration
	fi # end AX6000-only sysupgrade backup+cleanup

	# libwebsockets pin to 4.3.3 (2026-12-01) -- AX6000 (qualcommax)
	# ONLY: ttyd 1.7.7 + libwebsockets 5.1.0 exits ~20ms after
	# "Listening on port: 7681" (clean exit 0, zero errors; reproduced
	# 6x on the live AP 2026-12-01 07:38-07:43, independent of startup
	# method / -i / -W / log level). Upstream evidence: libwebsockets
	# 5.0.0 is documented to break ttyd (ALT Linux errata ALT-PU-2026-17585:
	# "broke ttyd package, possibly others"), and the official ttyd 1.7.7
	# release binary shipped against libwebsockets 4.3.3 (ttyd#1456).
	# Pin the feed Makefile back to 4.3.3 (hash verified three ways:
	# two codeload URL forms + the feed's own 4.3.3-era Makefile at
	# openwrt/packages commit feb64a05; SOVERSION 19 confirmed in the
	# 4.3.3 CMakeLists). Only ttyd consumes libwebsockets in this
	# image (apk db: libwebsockets-full23 + ttyd + luci-app-ttyd),
	# so the downgrade affects nothing else. The 5.1.0 Makefile is
	# kept as the base (GCC 15 workaround + DISABLE_WERROR stay);
	# the two 5.x-only CMake options (LWS_ROLE_QUIC, LWS_WITH_HTTP3)
	# do not exist in 4.3.3 and CMake ignores unknown -D vars.
	# CMake 4 compat (2026-12-01, run 46554275522): 4.3.3's
	# CMakeLists.txt:25 is cmake_minimum_required(VERSION 2.8.12)
	# and OpenWrt master now builds with host CMake 4.x, which
	# removed < 3.5 compat ("Configuring incomplete" at the
	# .configured step). Fix is the flag CMake itself prescribes:
	# -DCMAKE_POLICY_VERSION_MINIMUM=3.5 via CMAKE_OPTIONS (it
	# reaches the configure command line like the other -D vars;
	# verified locally with real CMake 4.4.5 + real 4.3.3 source:
	# configure fails without it, completes and builds
	# libwebsockets.so with it).
	# Reverting is deleting this block.
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
	LWS_MK="feeds/packages/libs/libwebsockets/Makefile"
	[ -f "$LWS_MK" ] || { echo "ERROR: libwebsockets feed Makefile missing: $LWS_MK"; exit 1; }
	sed -i 's/^PKG_VERSION:=.*/PKG_VERSION:=4.3.3/' "$LWS_MK"
	sed -i 's/^PKG_HASH:=.*/PKG_HASH:=6fd33527b410a37ebc91bb64ca51bdabab12b076bc99d153d7c5dd405e4bdf90/' "$LWS_MK"
	sed -i 's/^[[:space:]]*ABI_VERSION:=.*/  ABI_VERSION:=19/' "$LWS_MK"
	sed -i '/^CMAKE_OPTIONS += -DDISABLE_WERROR=ON$/a CMAKE_OPTIONS += -DCMAKE_POLICY_VERSION_MINIMUM=3.5' "$LWS_MK"
	grep -q "^PKG_VERSION:=4.3.3$" "$LWS_MK" || { echo "ERROR: libwebsockets pin failed (PKG_VERSION)"; exit 1; }
	grep -q "^PKG_HASH:=6fd33527b410a37ebc91bb64ca51bdabab12b076bc99d153d7c5dd405e4bdf90$" "$LWS_MK" || { echo "ERROR: libwebsockets pin failed (PKG_HASH)"; exit 1; }
	grep -q "ABI_VERSION:=19" "$LWS_MK" || { echo "ERROR: libwebsockets pin failed (ABI_VERSION)"; exit 1; }
	grep -q "CMAKE_POLICY_VERSION_MINIMUM=3.5" "$LWS_MK" || { echo "ERROR: libwebsockets CMake 4 compat flag missing"; exit 1; }
	echo "libwebsockets pin OK: 4.3.3 (ABI 19) for ttyd 1.7.7"
	fi # end AX6000-only libwebsockets 4.3.3 pin

	# sing-box-lx (2026-11-22) -- AX6000 (qualcommax) ONLY: bake the
	# sing-box-lx 1.14.4-lx.39 arm64 binary (Leadaxe/sing-box-lx fork;
	# Updated 2026-11-30 from lx.36 to lx.39: tarball 28,395,886 B SHA
	# 7393c4ce..., binary 77,453,480 B SHA b5cb4697...; lx.39 is pure
	# additions, and lx.36->lx.39 also picks up the lx.38 #89 urltest
	# fixes; lx.40 held one round (urltest mode rename + failover
	# semantics change, released only ~21h ago).
	# the "type": "masque" outbound for Cloudflare WARP exists only in
	# this fork -- the feed sing-box-tiny lacks it, so it was removed
	# from Configs/xiaomi_ax6000_nss) + the LuCI sing-box UI
	# (controller/view, AX6000-only variant since 2026-11-25 v2: page
	# load no longer runs a full sing-box check, warp-masque is optional;
	# the main router still runs the unpatched UI) + the
	# subscription auto-refresh cron + a starter config (direct
	# + urltest skeleton, NO subscriptions -- the user adds
	# those after flashing) + the geoip/geosite rule sets + the procd
	# init script + UCI config (enabled=0: the AX6000 is an AP for
	# now, so sing-box stays off -- no proxy/TUN on the AP; it is
	# enabled when the box becomes the main router at Tongda).
	# (2026-11-25 v5) WARP is injected into the starter at build time
	# from GitHub Actions secrets (AX6000_WARP_PRIVATE_KEY / _IPV4 /
	# _IPV6): a fresh WARP account registered 2026-11-25 for the AX6000
	# only (ECDSA key, MASQUE protocol -- the old key leaked with the
	# public v1 release and is refused by Cloudflare). The repo config
	# stays keyless (no private_key in git); the injection happens here,
	# AFTER the keyless checks below, so the repo never holds a key.
	# The injected warp-masque outbound + a "warp" urltest fallback
	# group ([warp-masque, direct]) become route.final and the non-CN
	# rule target: WARP healthy -> traffic via WARP; WARP dead ->
	# urltest falls back to direct, no whole-network black hole
	# (2026-11-25 10:54 the dead-WARP + final=warp-masque black hole
	# dropped the WiFi). The endpoint public_key (pin) is Cloudflare's
	# server key -- verified 2026-11-25 to match the 162.159.198.2
	# certificate -- and is NOT a secret; it is hardcoded in the
	# injection below. If the secrets are absent (e.g. a fork build),
	# the injection is skipped and the keyless starter ships as-is.
	# The binary is NOT vendored in the repo (77,453,480 B is too large
	# for the git-data API push, same as the mihomo core below; it is
	# fetched here at build time from the pinned sing-box-lx release,
	# hash-verified twice: the .tar.gz SHA256, then the extracted
	# binary size + SHA256). Fail fast if the download, either hash,
	# or the binary size does not match, or any vendored file is
	# missing, the starter config is not valid JSON, or a secret
	# leaked into the starter config.
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
	mkdir -p files/usr/bin files/usr/lib/lua/luci/controller files/usr/lib/lua/luci/view/sing-box files/etc/sing-box files/etc/init.d files/etc/config
	SINGBOX_URL="https://github.com/Leadaxe/sing-box-lx/releases/download/v1.14.4-lx.39/sing-box-1.14.4-lx.39-linux-arm64.tar.gz"
	SINGBOX_TGZ_SHA256="7393c4cecca79325204dc0fbae573594047703f7c3dd40216b10a5fa4817184c"
	curl -fsSL -o sing-box-1.14.4-lx.39-linux-arm64.tar.gz "$SINGBOX_URL" || { echo "ERROR: sing-box download failed"; exit 1; }
	echo "$SINGBOX_TGZ_SHA256  sing-box-1.14.4-lx.39-linux-arm64.tar.gz" | sha256sum -c - || { echo "ERROR: sing-box .tar.gz SHA256 mismatch"; exit 1; }
	tar xzf sing-box-1.14.4-lx.39-linux-arm64.tar.gz sing-box-1.14.4-lx.39-linux-arm64/sing-box || { echo "ERROR: sing-box tar extract failed"; exit 1; }
	mv sing-box-1.14.4-lx.39-linux-arm64/sing-box files/usr/bin/sing-box || { echo "ERROR: sing-box move to tree files/ failed"; exit 1; }
	rm -rf sing-box-1.14.4-lx.39-linux-arm64 sing-box-1.14.4-lx.39-linux-arm64.tar.gz
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/usr/lib/lua/luci/controller/sing-box.lua" files/usr/lib/lua/luci/controller/sing-box.lua
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/usr/lib/lua/luci/view/sing-box/sing-box.htm" files/usr/lib/lua/luci/view/sing-box/sing-box.htm
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/sing-box/sub-refresh-cron.lua" files/etc/sing-box/sub-refresh-cron.lua
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/sing-box/config.json" files/etc/sing-box/config.json
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/sing-box/geoip-cn.srs" files/etc/sing-box/geoip-cn.srs
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/sing-box/geosite-cn.srs" files/etc/sing-box/geosite-cn.srs
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/sing-box/geosite-nocn.srs" files/etc/sing-box/geosite-nocn.srs
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/init.d/sing-box" files/etc/init.d/sing-box
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/config/sing-box" files/etc/config/sing-box
	chmod 755 files/usr/bin/sing-box files/etc/init.d/sing-box
	for f in usr/bin/sing-box usr/lib/lua/luci/controller/sing-box.lua usr/lib/lua/luci/view/sing-box/sing-box.htm etc/sing-box/sub-refresh-cron.lua etc/sing-box/config.json etc/sing-box/geoip-cn.srs etc/sing-box/geosite-cn.srs etc/sing-box/geosite-nocn.srs etc/init.d/sing-box etc/config/sing-box; do
		[ -f "files/$f" ] || { echo "ERROR: sing-box overlay missing from tree files/: $f"; exit 1; }
	done
	[ -x files/usr/bin/sing-box ] || { echo "ERROR: sing-box binary not executable in tree files/"; exit 1; }
	[ -x files/etc/init.d/sing-box ] || { echo "ERROR: sing-box init not executable in tree files/"; exit 1; }
	[ "$(stat -c%s files/usr/bin/sing-box)" -eq 77453480 ] || { echo "ERROR: sing-box binary size changed (expected 77453480)"; exit 1; }
	[ "$(sha256sum files/usr/bin/sing-box | cut -d' ' -f1)" = "b5cb4697e7a73f822b0c3a8b1525a8e3101c1d35d8196e80b3714f9f84c4bfde" ] || { echo "ERROR: sing-box binary SHA256 mismatch"; exit 1; }
	[ "$(md5sum files/usr/lib/lua/luci/controller/sing-box.lua | cut -d' ' -f1)" = "c7b48d92fce265923a6e99b7f86577db" ] || { echo "ERROR: sing-box controller MD5 mismatch"; exit 1; }
	[ "$(md5sum files/usr/lib/lua/luci/view/sing-box/sing-box.htm | cut -d' ' -f1)" = "a58d7453a004cd7f2c50e6b93fc1741c" ] || { echo "ERROR: sing-box view MD5 mismatch"; exit 1; }
	[ "$(md5sum files/etc/sing-box/sub-refresh-cron.lua | cut -d' ' -f1)" = "3c9be3940f2b15c2cfcdb56e7baf797b" ] || { echo "ERROR: sing-box cron MD5 mismatch"; exit 1; }
	grep -q "option enabled '0'" files/etc/config/sing-box || { echo "ERROR: sing-box UCI config must be enabled=0 for AP mode"; exit 1; }
	python3 -c "import json; json.load(open('files/etc/sing-box/config.json'))" || { echo "ERROR: sing-box starter config is not valid JSON"; exit 1; }
	# Secret policy (2026-11-25 v2, revised v5): NO credentials in the
	# REPO. The starter config in git must not contain private_key /
	# subscription / vless / uuid / password / token strings at all.
	# The AX6000's own WARP key leaked with the public 2026-11-24
	# release (run 45433764272), so no key is ever committed to git.
	# (v5) The key DOES enter the firmware image, but only via GitHub
	# Actions secrets (AX6000_WARP_PRIVATE_KEY / _IPV4 / _IPV6), injected
	# by the step below AFTER these keyless checks -- the secret value
	# never touches the repo source, and the public release still
	# distributes the image (as every firmware does). This is the
	# parent-authorized exception for the AX6000's own WARP account.
	# The controller guards (rebuild_outbounds / ensure_other_backup /
	# scheme switch) handle a missing warp-masque, so a keyless starter
	# still refreshes and starts normally after the user adds subscriptions.
	! grep -qi "subscription\|vless\|uuid\|password\|token\|private_key" files/etc/sing-box/config.json || { echo "ERROR: sing-box starter config in git contains credentials (must never enter the repo)"; exit 1; }
	# Structural check: every referenced outbound must exist (a dangling
	# reference would make sing-box fail to start on first boot).
	python3 - <<'PYEOF' || { echo "ERROR: sing-box starter config structure invalid"; exit 1; }
import json
c = json.load(open('files/etc/sing-box/config.json'))
tags = {o['tag'] for o in c['outbounds']}
assert c['route']['final'] in tags, 'final outbound missing'
for r in c['route']['rules']:
    if 'outbound' in r:
        assert r['outbound'] in tags, 'rule outbound %s missing' % r['outbound']
for s in c.get('dns', {}).get('servers', []):
    assert 'detour' not in s, 'dns server still has a detour'
for o in c['outbounds']:
    if o['type'] == 'urltest':
        assert o.get('outbounds'), 'urltest %s has no members' % o['tag']
        for mm in o['outbounds']:
            assert mm in tags, 'urltest member %s missing' % mm
assert 'warp-masque' not in tags, 'starter must not contain warp-masque'
print('starter structure OK: outbounds', sorted(tags))
PYEOF
	# WARP injection (2026-11-25 v5): add the warp-masque outbound +
	# the "warp" urltest fallback group from GitHub Actions secrets.
	# Runs AFTER the keyless checks above, so the repo config stays
	# clean. If any secret is unset/empty the injection is skipped
	# (keyless starter ships as-is). The endpoint public_key below is
	# Cloudflare's server pin (verified 2026-11-25 to match the
	# 162.159.198.2 certificate) -- a public value, not a secret.
	# Fallback design: urltest group "warp" = [warp-masque, direct],
	# probed every 3m via http://cp.cloudflare.com/generate_204.
	# route.final and the non-CN rule both point at "warp": WARP
	# healthy -> traffic via WARP; WARP dead -> urltest probe fails
	# and the group falls back to direct, so the TUN never black-holes
	# the whole network (2026-11-25 10:54 WiFi outage). Never prints
	# the secret values (GitHub also masks registered secrets in logs).
	if [ -n "$AX6000_WARP_PRIVATE_KEY" ] && [ -n "$AX6000_WARP_IPV4" ] && [ -n "$AX6000_WARP_IPV6" ]; then
	python3 - <<'PYEOF' || { echo "ERROR: WARP injection into sing-box config failed"; exit 1; }
import base64, json, os
p = 'files/etc/sing-box/config.json'
c = json.load(open(p))
priv = os.environ['AX6000_WARP_PRIVATE_KEY'].strip()
ipv4 = os.environ['AX6000_WARP_IPV4'].strip()
ipv6 = os.environ['AX6000_WARP_IPV6'].strip()
# The private_key must be a base64 DER EC private key (x509.ParseECPrivateKey).
der = base64.b64decode(priv)
assert der[:3] == b'\x30\x77\x02' and len(der) == 121, 'WARP private_key is not a P-256 EC DER key'
assert ipv4.endswith('/32') and ipv6.endswith('/128'), 'WARP tunnel addresses need /32 and /128'
warp = {
    'ipv6': ipv6, 'mtu': 1280, 'server_port': 443, 'ip': ipv4,
    'profile': 'cloudflare', 'private_key': priv, 'server': '162.159.198.2',
    'type': 'masque',
    'public_key': 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==',
    'vhttp': 'auto', 'tag': 'warp-masque',
}
warpgroup = {
    'type': 'urltest', 'tag': 'warp',
    'outbounds': ['warp-masque', 'direct'],
    'url': 'http://cp.cloudflare.com/generate_204',
    'interval': '3m', 'tolerance': 50,
}
c['outbounds'].append(warp)
c['outbounds'].append(warpgroup)
c['route']['final'] = 'warp'
n = 0
for r in c['route']['rules']:
    if r.get('rule_set') == 'geosite-geolocation-!cn':
        r['outbound'] = 'warp'
        n += 1
assert n == 1, 'expected exactly one geosite-geolocation-!cn rule, found %d' % n
tags = {o['tag'] for o in c['outbounds']}
assert c['route']['final'] in tags, 'final outbound missing after injection'
for r in c['route']['rules']:
    if 'outbound' in r:
        assert r['outbound'] in tags, 'rule outbound %s missing after injection' % r['outbound']
for o in c['outbounds']:
    if o['type'] == 'urltest':
        assert o.get('outbounds'), 'urltest %s has no members' % o['tag']
        for mm in o['outbounds']:
            assert mm in tags, 'urltest member %s missing' % mm
# (v5, item 6) no DNS server may carry a detour: a detour to an empty
# direct outbound is FATAL at runtime ("detour to an empty direct
# outbound makes no sense", 2026-11-25 live crash loop). The "remote"
# DoH server must run without a detour (default route = direct).
for s in c.get('dns', {}).get('servers', []):
    assert 'detour' not in s, 'dns server %s still has a detour' % s.get('tag')
assert 'warp-masque' in tags and 'warp' in tags, 'WARP outbounds missing after injection'
json.dump(c, open(p, 'w'), indent=2)
print('WARP injected: outbounds', sorted(tags), '| final =', c['route']['final'])
PYEOF
	# Re-validate the injected config parses as JSON (structure was
	# asserted inside the injection step above).
	python3 -c "import json; json.load(open('files/etc/sing-box/config.json'))" || { echo "ERROR: injected sing-box config is not valid JSON"; exit 1; }
	echo "WARP injected into sing-box starter: warp-masque + warp fallback group, final=warp"
	else
	echo "WARP secrets absent: shipping keyless sing-box starter (no warp-masque, final=direct)"
	fi
	echo "sing-box overlay check OK: 10 files in tree files/, binary 77453480 B SHA256 verified, UI MD5s verified, starter config valid, repo config keyless"
	fi # end AX6000-only sing-box overlay

	# OpenClash Meta core (2026-11-19, user decision) -- AX6000
	# (qualcommax) ONLY: bake the mihomo binary into the image so
	# OpenClash works out of the box (the core was missing; 5.1M
	# overlay could never hold it). Downloaded here at build time
	# (pinned release, hash-verified) into the tree files/ overlay
	# at the path OpenClash expects (/etc/openclash/core/clash_meta,
	# per luci-app-openclash openclash_core.sh: meta_core_path).
	# Source: MetaCubeX/mihomo Prerelease-Alpha faf5a5e linux-arm64.
	# (Updated 2026-11-24 from alpha-100ff73: the rolling Prerelease-Alpha
	# release pruned the 100ff73 asset on 2026-11-24, so the old pin 404s;
	# c7af25c is the current alpha, verified locally before pinning:
	# .gz 20,699,230 B SHA256 ed32ca6d..., binary 57,409,662 B SHA256
	# 5e7875e1.... No stable release is newer than alpha-100ff73
	# (v1.19.34 is 2026-11-11, older than the Nov 20 alpha build), so
	# the alpha channel is kept; this pin is NOT chased daily.)
	# (Updated 2026-11-25 from alpha-c7af25c: same pruning, c7af25c 404s
	# on 2026-11-25; dd74780 is the current alpha, verified locally:
	# .gz 20,698,749 B SHA256 998030ac..., binary 57,409,662 B SHA256
	# ba6bbd15....)
	# (Updated 2026-11-29 from alpha-dd74780: same pruning, dd74780 404s
	# on 2026-11-29 (run 46224354810, router-mode build); 5807ee0 is the
	# current alpha, verified locally: .gz 20,698,631 B SHA256
	# 6dd540c6..., binary 57,409,662 B SHA256 00acb450....)
	# (Updated 2026-11-30 from alpha-5807ee0: same pruning, 5807ee0 asset
	# pruned (0 left in Prerelease-Alpha, 2026-11-30 audit); faf5a5e is the
	# current alpha, verified locally: .gz 20,697,504 B SHA256
	# 23c0e18e..., binary 57,409,662 B SHA256 b62d7528....)
	# The binary is
	# NOT vendored in the repo (57M is too large for the git-data API
	# push; it is fetched here like the other externals). Fail fast
	# if the download, the .gz hash, the size, the arch, or the
	# binary hash does not match. Space: Lucky (~14M,
	# incompressible) + cloudflared (~25M) removed frees ~39M
	# uncompressed; mihomo is 57,409,662 B uncompressed but
	# xz-compresses to ~13.7M, so the squashfs SHRINKS ~7M and fits
	# the 70.6M rootfs UBI volume with room to spare.
	# x86_64 (main router) is amd64, NOT arm64: the arm64 binary
	# cannot run there. Skip this block on x86_64; OpenClash keeps
	# its previous behavior of downloading the correct-arch core on
	# first run (as the current production firmware does).
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
	mkdir -p files/etc/openclash/core
	MIHOMO_URL="https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/mihomo-linux-arm64-alpha-faf5a5e.gz"
	MIHOMO_GZ_SHA256="23c0e18e57010c0e47761ee90fb047e2d9ceab4597ce5d889dd7c314beb81b1a"
	curl -fsSL -o mihomo-linux-arm64-alpha-faf5a5e.gz "$MIHOMO_URL" || { echo "ERROR: mihomo download failed"; exit 1; }
	echo "$MIHOMO_GZ_SHA256  mihomo-linux-arm64-alpha-faf5a5e.gz" | sha256sum -c - || { echo "ERROR: mihomo .gz SHA256 mismatch"; exit 1; }
	gzip -dc mihomo-linux-arm64-alpha-faf5a5e.gz > files/etc/openclash/core/clash_meta || { echo "ERROR: mihomo gunzip failed"; exit 1; }
	chmod 755 files/etc/openclash/core/clash_meta
	rm -f mihomo-linux-arm64-alpha-faf5a5e.gz
	[ -f files/etc/openclash/core/clash_meta ] || { echo "ERROR: clash_meta missing from tree files/"; exit 1; }
	[ -x files/etc/openclash/core/clash_meta ] || { echo "ERROR: clash_meta not executable in tree files/"; exit 1; }
	[ "$(wc -c < files/etc/openclash/core/clash_meta)" -eq 57409662 ] || { echo "ERROR: clash_meta size changed (expected 57409662)"; exit 1; }
	echo "b62d75282a78c2c7cf324c952ac3bc370f39e2be92f7ef1cca650eeca7086957  files/etc/openclash/core/clash_meta" | sha256sum -c - || { echo "ERROR: clash_meta SHA256 mismatch"; exit 1; }
	file files/etc/openclash/core/clash_meta | grep -q "ARM aarch64" || { echo "ERROR: clash_meta is not ARM aarch64 ELF"; exit 1; }
	file files/etc/openclash/core/clash_meta | grep -q "ELF 64-bit" || { echo "ERROR: clash_meta is not 64-bit ELF"; exit 1; }
	echo "Meta core check OK: clash_meta 57409662 B, aarch64 ELF, SHA256 verified"
	fi # end AX6000-only mihomo arm64 core

	# Clash kernel restore init (2026-11-24 lite firmware) -- AX6000
	# (qualcommax) ONLY: bake /etc/init.d/clash-kernel-restore (START=98,
	# runs before OpenClash START=99) so a deleted/whiteouted core is
	# restored from ROM to /tmp on every boot. The 12MB overlay cannot
	# hold the 57MB core, and the UI "delete core" leaves a whiteout
	# that hides the ROM file (2026-11-24: the user deleted the core,
	# overlay stayed 10.5MB free, the UI update kept failing with
	# "No space left"). The script is idempotent and version-tolerant:
	# it only restores when the core path is missing/empty/broken and
	# never downgrades a core the user updated via the UI.
	# The rc.d symlink is GENERATED here, not vendored (the git-data
	# API push cannot carry symlinks -- same as sysupgrade-cleanup).
	if grep -q "^CONFIG_TARGET_qualcommax=y" .config 2>/dev/null; then
	mkdir -p files/etc/init.d files/etc/rc.d
	cp -a "$GITHUB_WORKSPACE/Files-ax6000/etc/init.d/clash-kernel-restore" files/etc/init.d/clash-kernel-restore
	ln -sf ../init.d/clash-kernel-restore files/etc/rc.d/S98clash-kernel-restore
	chmod 755 files/etc/init.d/clash-kernel-restore
	[ -f files/etc/init.d/clash-kernel-restore ] || { echo "ERROR: clash-kernel-restore init missing from tree files/"; exit 1; }
	[ -x files/etc/init.d/clash-kernel-restore ] || { echo "ERROR: clash-kernel-restore init not executable in tree files/"; exit 1; }
	[ -L files/etc/rc.d/S98clash-kernel-restore ] || { echo "ERROR: S98clash-kernel-restore is not a symlink in tree files/"; exit 1; }
	[ "$(readlink files/etc/rc.d/S98clash-kernel-restore)" = "../init.d/clash-kernel-restore" ] || { echo "ERROR: S98clash-kernel-restore symlink target wrong"; exit 1; }
	grep -q "^START=98$" files/etc/init.d/clash-kernel-restore || { echo "ERROR: clash-kernel-restore missing START=98"; exit 1; }
	grep -q "/rom/etc/openclash/core/clash_meta" files/etc/init.d/clash-kernel-restore || { echo "ERROR: clash-kernel-restore missing ROM source path"; exit 1; }
	grep -q "/tmp/clash-kernel-restore.log" files/etc/init.d/clash-kernel-restore || { echo "ERROR: clash-kernel-restore missing log path"; exit 1; }
	sh -n files/etc/init.d/clash-kernel-restore || { echo "ERROR: clash-kernel-restore fails shell syntax check"; exit 1; }
	echo "clash-kernel-restore check OK: init + rc.d symlink in tree files/"
	fi # end AX6000-only clash-kernel-restore init

	# pbr stop/start nft residue fix (2026-11-21, main-router next build).
	# ROOT CAUSE (verified on the live main router 2026-11-21): pbr
	# 1.2.2's stop_service() only deletes the ruleset file
	# (/usr/share/nftables.d/ruleset-post/30-pbr.nft) and cleans the
	# ip rules/routing tables -- it leaves the LIVE pbr chains, mark
	# chains and sets in the fw4 table. The next start's `nft -c -f`
	# validation then fails on `add chain` (chain already exists), so
	# a stop/start cycle used to require a full reboot (14:57 restart
	# hung 8 min and was killed; LuCI stop/start only recovered after
	# a whole-router reboot). Fix: on stop, flush/delete the live nft
	# objects AND reload fw4 (the file is gone, so fw4 rebuilds the
	# tables without any pbr state); on start, also clean the marking
	# chains before rebuilding. Gated on pbr being selected, and the
	# patch fails fast if upstream pbr changes the anchor lines.
	if grep -q "^CONFIG_PACKAGE_pbr=y" .config 2>/dev/null; then
	PBR_INIT="feeds/packages/net/pbr/files/etc/init.d/pbr"
	[ -f "$PBR_INIT" ] || { echo "ERROR: pbr init script missing from feeds: $PBR_INIT"; exit 1; }
	python3 - "$PBR_INIT" <<'PYEOF'
import sys
path = sys.argv[1]
src = open(path).read()
# Patch A (stop_service): extend cleanup to the live nft objects.
old_a = "\tif nft_file 'delete' 'main' && \\\n\t\tcleanup 'main_table' 'rt_tables' && \\\n\t\tip route flush cache; then\n\t\toutput_okn\n\telse\n\t\toutput_failn\n\tfi\n\tunset ifaceMark"
new_a = "\tif nft_file 'delete' 'main' && \\\n\t\tcleanup 'main_table' 'rt_tables' 'main_chains' 'marking_chains' 'sets' && \\\n\t\tip route flush cache; then\n\t\toutput_okn\n\telse\n\t\toutput_failn\n\tfi\n\t# The ruleset file is gone, so a fw4 reload rebuilds the tables\n\t# without any pbr chains/sets/jump rules. Without this, the live\n\t# pbr chains survive the stop and the next start's `nft -c -f`\n\t# validation fails on `add chain` (chain already exists) -- this\n\t# is why a stop/start cycle used to require a full reboot.\n\t# (2026-11-21: pbr stop/start nft residue root cause.)\n\t! nft_file 'exists' 'main' && fw4 -q reload >/dev/null 2>&1\n\tunset ifaceMark"
assert src.count(old_a) == 1, 'pbr stop_service anchor not found exactly once (upstream changed?)'
src = src.replace(old_a, new_a)
# Patch B (start_service on_start/on_reload): also clean marking chains.
old_b = "\t\t\tcleanup 'main_table' 'rt_tables' 'main_chains' 'sets'"
new_b = "\t\t\tcleanup 'main_table' 'rt_tables' 'main_chains' 'marking_chains' 'sets'"
assert src.count(old_b) == 1, 'pbr start_service anchor not found exactly once (upstream changed?)'
src = src.replace(old_b, new_b)
open(path, 'w').write(src)
print('pbr init patch OK: stop flushes nft objects + fw4 reload, start cleans marking chains')
PYEOF
	grep -q "cleanup 'main_table' 'rt_tables' 'main_chains' 'marking_chains' 'sets'" "$PBR_INIT" || { echo "ERROR: pbr init patch did not apply (stop)"; exit 1; }
	grep -q "! nft_file 'exists' 'main' && fw4 -q reload" "$PBR_INIT" || { echo "ERROR: pbr init patch did not apply (fw4 reload)"; exit 1; }
	sh -n "$PBR_INIT" || { echo "ERROR: patched pbr init fails shell syntax check"; exit 1; }
	echo "pbr nft cleanup check OK: init patched, syntax valid"
	fi # end pbr nft cleanup fix

	# nlbwmon rmem_max (2026-11-21, main-router next build) -- x86_64
	# ONLY. Bake the sysctl fix into the image via a uci-defaults
	# script (same method as the live-router runtime fix, which was
	# verified 2026-11-21: 3 minutes with zero errors after the
	# change). Without this, a reflash loses the runtime fix in
	# /etc/sysctl.conf and nlbwmon goes back to logging
	# "Netlink receive failure: Out of memory" every minute.
	if grep -q "^CONFIG_TARGET_x86_64=y" .config 2>/dev/null; then
	mkdir -p files/etc/uci-defaults
	cp -a "$GITHUB_WORKSPACE/Files-x86_64/etc/uci-defaults/99-nlbwmon-sysctl" files/etc/uci-defaults/99-nlbwmon-sysctl
	[ -f files/etc/uci-defaults/99-nlbwmon-sysctl ] || { echo "ERROR: 99-nlbwmon-sysctl missing from tree files/"; exit 1; }
	chmod 755 files/etc/uci-defaults/99-nlbwmon-sysctl
	[ -x files/etc/uci-defaults/99-nlbwmon-sysctl ] || { echo "ERROR: 99-nlbwmon-sysctl not executable in tree files/"; exit 1; }
	grep -q "net.core.rmem_max=2097152" files/etc/uci-defaults/99-nlbwmon-sysctl || { echo "ERROR: 99-nlbwmon-sysctl missing rmem_max=2097152"; exit 1; }
	sh -n files/etc/uci-defaults/99-nlbwmon-sysctl || { echo "ERROR: 99-nlbwmon-sysctl fails shell syntax check"; exit 1; }
	echo "nlbwmon sysctl check OK: 99-nlbwmon-sysctl in tree files/, executable, rmem_max=2097152"
	fi # end x86_64-only nlbwmon sysctl

	# OpenClash Meta core (2026-11-21, main-router next build) -- x86_64
	# (amd64) ONLY. Same role as the AX6000 arm64 block above, but the
	# amd64 binary (the arm64 binary cannot run on x86_64). Bake the
	# mihomo binary into the image so OpenClash works out of the box
	# instead of downloading the core on first run (the current
	# production firmware has alpha-gbc76c13, 16,021,484 B, fetched by
	# the panel; this build moves to the latest Prerelease-Alpha).
	# Source: MetaCubeX/mihomo Prerelease-Alpha 100ff73 linux-amd64.
	# The binary is NOT vendored in the repo (62M is too large for the
	# git-data API push; it is fetched here like the other externals).
	# Fail fast if the download, the .gz hash, the size, the arch, or
	# the binary hash does not match. Space: x86_64 rootfs is 1024M,
	# the 62M binary xz-compresses to ~14M, so it fits easily.
	# Gated on x86_64 specifically (NOT merely "not qualcommax", so
	# no ARM target gets an amd64 binary by mistake).
	if grep -q "^CONFIG_TARGET_x86_64=y" .config 2>/dev/null; then
	mkdir -p files/etc/openclash/core
	MIHOMO_URL="https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/mihomo-linux-amd64-alpha-100ff73.gz"
	MIHOMO_GZ_SHA256="a7b29487a5c68404e3e89e8d9634700d24415c0f0381eda6aa53363600aa2d32"
	curl -fsSL -o mihomo-linux-amd64-alpha-100ff73.gz "$MIHOMO_URL" || { echo "ERROR: mihomo amd64 download failed"; exit 1; }
	echo "$MIHOMO_GZ_SHA256  mihomo-linux-amd64-alpha-100ff73.gz" | sha256sum -c - || { echo "ERROR: mihomo amd64 .gz SHA256 mismatch"; exit 1; }
	gzip -dc mihomo-linux-amd64-alpha-100ff73.gz > files/etc/openclash/core/clash_meta || { echo "ERROR: mihomo amd64 gunzip failed"; exit 1; }
	chmod 755 files/etc/openclash/core/clash_meta
	rm -f mihomo-linux-amd64-alpha-100ff73.gz
	[ -f files/etc/openclash/core/clash_meta ] || { echo "ERROR: clash_meta amd64 missing from tree files/"; exit 1; }
	[ -x files/etc/openclash/core/clash_meta ] || { echo "ERROR: clash_meta amd64 not executable in tree files/"; exit 1; }
	[ "$(wc -c < files/etc/openclash/core/clash_meta)" -eq 61890686 ] || { echo "ERROR: clash_meta amd64 size changed (expected 61890686)"; exit 1; }
	echo "ffc9faaf465d2a6ce4c2672bc782de7c1be87bb0bf5836d167c28c163d4dcca8  files/etc/openclash/core/clash_meta" | sha256sum -c - || { echo "ERROR: clash_meta amd64 SHA256 mismatch"; exit 1; }
	file files/etc/openclash/core/clash_meta | grep -q "x86-64" || { echo "ERROR: clash_meta amd64 is not x86-64 ELF"; exit 1; }
	file files/etc/openclash/core/clash_meta | grep -q "ELF 64-bit" || { echo "ERROR: clash_meta amd64 is not 64-bit ELF"; exit 1; }
	echo "Meta core amd64 check OK: clash_meta 61890686 B, x86-64 ELF, SHA256 verified"
	fi # end x86_64-only mihomo amd64 core
}
