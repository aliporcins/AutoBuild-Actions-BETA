-- LuCI 控制器：sing-box 管理页（状态 / 节点 / 订阅 / 规则 / 高级 五页签）
-- 后端用 Lua + luci.jsonc；订阅解析、节点分组、规则编辑全在路由器本地完成。
-- config.json 只在用户保存且 sing-box check 通过后才原子替换。
-- 红线：warp-masque 出口、DNS final=remote、102 排除（第一条）绝不动；
-- VM 排除（192.168.2.100/32）与 Tailscale 排除（tailscale.com）是保隧道的默认规则，
-- 页面上标为“保护规则”，102 排除不可删、不可移位。
module("luci.controller.sing-box", package.seeall)

local _ = _ or function(s) return s end

local CONFFILE = "/etc/sing-box/config.json"
local NODESFILE = "/etc/sing-box/nodes.json"
local SUBSFILE = "/etc/sing-box/subscriptions.json"
local INIT = "/etc/init.d/sing-box"
local PROG = "/usr/bin/sing-box"
local TMPFILE = "/etc/sing-box/.config.json.tmp"
local CHECKOUT = "/tmp/sing-box-check.out"
local MAX_CONFIG = 524288  -- 512 KiB（新配置约 108KB）
local CLASH_API = "127.0.0.1:9090"
local PROXIES_CACHE = "/tmp/sb-proxies-cache.json"  -- /proxies 短期缓存（O2：TTL 10 秒；一次打开页面里 page 请求与 traffic 轮询共用一次下载+解析）
local PROXIES_TTL = 10
local MANUAL_TAG = "manual"  -- 手动锁定 selector 的 tag
local MANUAL_STATE = "/etc/sing-box/manual-lock.json"  -- 锁定前原出口备份（恢复用）
local SCHEME_TAG = "scheme"  -- 方案 A/B selector 的 tag（不重启切换方案用）
local LAT_CACHE = "/tmp/sing-box-latency.json"  -- 延迟缓存（异步刷新，页面不阻塞）
local LAT_LOCK = "/tmp/sing-box-latency.lock"  -- 延迟后台刷新锁（防并发，30 秒过期）
local HEALTH_CACHE = "/tmp/sb-health-cache.json"  -- 网络健康探针缓存（异步刷新，页面不阻塞）
local HEALTH_LOCK = "/tmp/sb-health.lock"  -- 健康探针后台刷新锁（防并发，30 秒过期）
local HEALTH_TMP = "/tmp/sb-health-"
local HEALTH_DONE = "/tmp/sb-health-done"
local HEALTH_TTL = 60  -- 健康缓存有效期 60 秒（traffic 10 秒轮询带回，过期才重测）
local PING_CACHE = "/tmp/sing-box-ping-cache.json"  -- ping 兜底缓存：节点无代理延迟时显示服务器 ICMP ping（仅供参考，不代表节点可用）
local PING_LOCK = "/tmp/sing-box-ping.lock"  -- ping 后台刷新锁（防并发，30 秒过期）
local PING_LIST = "/tmp/sing-box-ping-list"  -- ping 清单（每行一个 server，与临时文件序号对应；注意：不能用 /tmp/sb-ping- 前缀，否则会被触发时的 rm -f /tmp/sb-ping-* 误删，2026-11-30 实测）
local PING_TMP = "/tmp/sb-ping-"
local PING_DONE = "/tmp/sb-ping-done"
local PING_TTL = 300  -- ping 缓存有效期 5 分钟
local PING_MAX_SERVERS = 30  -- 单轮最多 ping 的服务器数（按 server 去重后）
local PING_WAN = "pppoe-wan"  -- ping 走直连 WAN 的接口名（主路由 PPPoE WAN；直接 ping 会被 TUN 截答、约 1ms 假值，2026-11-30 实测）
local IP_CACHE = "/tmp/sing-box-ip.json"  -- IP 归属缓存：成功值 5 分钟，直连/代理分开记新鲜度
local IP_CACHE_TTL = 300  -- 成功结果缓存（ip-api 免费限流 45 次/分钟，缓存后远低于限流）
local IP_FAIL_TTL = 30  -- 全部查不到时 30 秒内不再重查（防页面反复加载连续打失败的源）
local CPU_CACHE = "/tmp/sing-box-cpu.json"  -- CPU 采样缓存（两次采样算使用率）
local CHECK_CACHE = "/tmp/sing-box-check-cache.json"  -- check／version 缓存：check 按配置 md5、version 按二进制 mtime（见 get_state）
local LAT_HIST_FILE = "/tmp/sing-box-latency-history.json"  -- 节点延迟历史（每节点最近 10 次变化点）+ 自动组换节点历史
local TRAFFIC_ACCUM_FILE = "/tmp/sing-box-traffic-accum.json"  -- 按站点流量累加（过去 1 小时窗口，Top 10 用）
local USERINFOFILE = "/etc/sing-box/sub-userinfo.json"  -- 订阅流量/到期（Subscription-Userinfo 响应头，刷新时更新）
local CUSTOM_GROUPS_FILE = "/etc/sing-box/custom-groups.json"  -- 自定义组定义（组名/出口/域名）；面板同步进 config.json 规则（sing-box 规则不接受未知字段，组名不能写进规则，须另存状态文件）
local SUB_UA = "ClashMeta/1.18.0"  -- 订阅拉取 UA（部分机场只给 Clash 客户端回 userinfo 响应头）
-- 订阅拉取 UA 参数：默认 SUB_UA；订阅项可带 ua 字段覆盖；ua 为 ""（空串）时不传 -A（用 curl 默认 UA）。
-- 免流500G 的订阅服务按 UA 分发内容：Clash UA 回 Clash YAML、sing-box UA 回 sing-box JSON，
-- 只有默认 UA 回 base64 链接；解析器只认链接文本，故该订阅必须用默认 UA 拉取。
-- 全局函数（不加 local）：action() 的 upvalue 已满 59/60，全局查找不占 upvalue（同 manual_member_tags）。
function sub_ua_arg(s)
	if s.ua ~= nil then
		if s.ua == "" then return "" end
		return " -A '" .. s.ua:gsub("'", "'\\''") .. "'"
	end
	return " -A '" .. SUB_UA .. "'"
end
local MANUAL_NODES_FILE = "/etc/sing-box/manual-nodes.txt"  -- 手动添加的节点链接（一行一条原始链接，600 权限）
local SUB_CRON_SCRIPT = "/etc/sing-box/sub-refresh-cron.lua"  -- 订阅自动更新脚本（cron 调）
local SUB_CRON_LOG = "/tmp/sing-box-sub-refresh.log"  -- 自动更新日志
local SUB_CRON_LINE = "0 4 * * * lua " .. SUB_CRON_SCRIPT  -- 每天 04:00

local jsonc = require("luci.jsonc")

-- ---------- 通用 ----------
local function read_file(path)
	local f = io.open(path, "r")
	if not f then return nil end
	local s = f:read("*a") or ""
	f:close()
	return s
end

local function write_file(path, content)
	local f = io.open(path, "w")
	if not f then return false end
	f:write(content)
	f:close()
	return true
end

local function read_json(path)
	local s = read_file(path)
	if not s or s == "" then return nil end
	local ok, v = pcall(jsonc.parse, s)
	if ok then return v end
	return nil
end

local function urldecode(s)
	if not s then return "" end
	s = s:gsub("+", " ")
	s = s:gsub("%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end)
	return s
end

-- ---------- 单次请求内解析缓存（O3） ----------
-- LuCI 每个 HTTP 请求都在全新的 Lua 虚拟机里跑本文件，chunk 级局部变量只在
-- 当次请求内有效；用它们缓存已解析的 config.json / nodes.json，一次请求
-- 只解析一次，跨请求不会串数据（新请求重新加载本文件，缓存为空）。
-- 写路径会清掉对应缓存（save_config_checked 清配置缓存、写 nodes.json 处清
-- 节点缓存），后续读取重新解析磁盘文件，与改前行为一致。
-- 注意：以下辅助是全局函数（非 local），因 action() 的 upvalue 已满
-- （文件内三处注释分别记 58/60、59/60、“已满 60”），再加 local 会超限；
-- 全局函数不占 upvalue（同 sub_ua_arg / trigger_ping_refresh 的写法）。
local _req_cfg = nil
local _req_cfg_loaded = false
local _req_cfg_text = nil
local _req_nodes = nil
local _req_nodes_loaded = false
local _req_submap = nil

function req_config()
	if not _req_cfg_loaded then
		_req_cfg = read_json(CONFFILE)
		_req_cfg_loaded = true
	end
	return _req_cfg
end

function req_config_text()
	if _req_cfg_text == nil then
		_req_cfg_text = read_file(CONFFILE) or ""
	end
	return _req_cfg_text
end

function drop_req_config()
	_req_cfg = nil
	_req_cfg_loaded = false
	_req_cfg_text = nil
end

function req_nodes()
	if not _req_nodes_loaded then
		_req_nodes = read_json(NODESFILE)
		_req_nodes_loaded = true
	end
	return _req_nodes
end

function drop_req_nodes()
	_req_nodes = nil
	_req_nodes_loaded = false
	_req_submap = nil
end

-- ---------- 分流方案 A/B（不重启切换） ----------
-- 国外流量规则（geosite geolocation-!cn）与 route.final 改指 scheme 选择器，
-- 切换只调 clash_api 改选择器的当前选中，不改配置、不重启。
-- scheme 选择器：成员 warp-masque（方案 A·H2）、warp-quic（方案 Q·H3）与 other（方案 B）；
-- 其 default 与当前方案保持同步，重启后从 default 恢复，即回到切换/上锁时的方案。
-- 旧配置（国外规则直接指 warp-masque/other，未迁移）仍按旧办法识别方案。
local function foreign_rule_index(cfg)
	if not cfg or not cfg.route or not cfg.route.rules then return nil end
	for i, r in ipairs(cfg.route.rules) do
		-- 规则集写法（rule_set，如 geosite-geolocation-!cn）
		if r.rule_set == "geosite-geolocation-!cn" then return i end
		-- 内联写法（geosite 列表）
		if r.geosite then
			for _, g in ipairs(r.geosite) do
				if g == "geolocation-!cn" then return i end
			end
		end
	end
	return nil
end

-- 确保 scheme 选择器存在（成员固定 warp-masque / warp-quic / other）；给 default 时同步更新
local function scheme_ensure_selector(cfg, default_target)
	local sel = nil
	for _, ob in ipairs(cfg.outbounds or {}) do
		if ob.tag == SCHEME_TAG and ob.type == "selector" then sel = ob break end
	end
	if not sel then
		sel = { type = "selector", tag = SCHEME_TAG, outbounds = { "warp-masque", "warp-quic", "other" }, default = default_target or "warp-masque" }
		cfg.outbounds[#cfg.outbounds + 1] = sel
	else
		sel.outbounds = { "warp-masque", "warp-quic", "other" }
		if default_target and default_target ~= "" then sel.default = default_target end
	end
	return sel
end

-- 读 scheme 选择器的 default（重启后从它恢复）
local function scheme_default(cfg)
	if not cfg then return nil end
	for _, ob in ipairs(cfg.outbounds or {}) do
		if ob.tag == SCHEME_TAG and ob.type == "selector" then return ob.default end
	end
	return nil
end

-- ---------- Clash API 共享取数（整合优化） ----------
-- /proxies 与 /connections 在一次请求里多处要用到（page/traffic/runtime），
-- 以前每处各自 curl（traffic 一次轮询发 4 次 /proxies + 1 次 /connections）。
-- 改成每请求只抓一次：模块级缓存 + 入口复位（page/action 开头清掉，
-- 保证跨请求不拿旧数据；PUT 改选择器、重启服务后立即失效，读回时不读脏数据）。
-- O2：再加 /tmp 文件缓存（TTL 10 秒），一次打开页面里 page 请求与 traffic
-- 轮询共用一次下载 + 解析；文件只由 clash_proxies_doc() 读写，PUT/重启走
-- clash_proxies_invalidate() 连文件一起失效，入口复位不删文件。
local _proxies_doc = nil
local _conns_doc = nil
local function clash_cache_reset()
	_proxies_doc = nil
	_conns_doc = nil
end
-- O2：PUT 改选择器 / 服务重启后，/proxies 文件缓存也须失效，否则读回 now 时
-- 会读到 PUT 前的旧文档而误报“切换未生效”。只清请求内缓存不够，须连文件一起删。
-- 注意：page()/action() 入口的 clash_cache_reset() 刻意不删文件——一次打开页面
-- 里 page 请求与 traffic 轮询正是靠该文件共用一次下载（TTL 10 秒）。
local function clash_proxies_invalidate()
	clash_cache_reset()
	os.remove(PROXIES_CACHE)
end
local function clash_proxies_doc()
	if _proxies_doc then return _proxies_doc end
	-- O2：跨请求共享（一次打开页面：page 请求抓一次写文件，10 秒内的 traffic
	-- 轮询直接读文件，不再 curl）；文件破损/过期/无 ts 时回落到 curl。
	local now = os.time()
	local cached = read_file(PROXIES_CACHE)
	if cached and cached ~= "" then
		local ok, doc = pcall(jsonc.parse, cached)
		if ok and doc and doc.proxies then
			local ts = tonumber(doc.ts)
			if ts and (now - ts) <= PROXIES_TTL then
				_proxies_doc = doc
				return doc
			end
		end
	end
	local sys = require("luci.sys")
	local body = sys.exec("curl -s --max-time 5 http://" .. CLASH_API .. "/proxies 2>/dev/null") or ""
	if body == "" then return nil end
	local ok, doc = pcall(jsonc.parse, body)
	if not ok or not doc or not doc.proxies then return nil end
	doc.ts = now
	write_file(PROXIES_CACHE, jsonc.stringify(doc))
	_proxies_doc = doc
	return doc
end
local function clash_connections_doc()
	if _conns_doc then return _conns_doc end
	local sys = require("luci.sys")
	local body = sys.exec("curl -s --max-time 5 http://" .. CLASH_API .. "/connections 2>/dev/null") or ""
	if body == "" then return nil end
	local ok, doc = pcall(jsonc.parse, body)
	if not ok or not doc or not doc.connections then return nil end
	_conns_doc = doc
	return doc
end

-- clash_api：读 scheme 当前选中出口（复用本请求已抓的 /proxies 文档）
local function clash_scheme_now()
	local doc = clash_proxies_doc()
	if not doc then return nil end
	local p = doc.proxies[SCHEME_TAG]
	if not p then return nil end
	return p.now or nil
end

-- clash_api：把 scheme 切换到指定出口（不重启），成功返回 true
local function clash_set_scheme(target)
	local sys = require("luci.sys")
	local esc = target:gsub("\\", "\\\\"):gsub('"', '\\"')
	local body = '{"name":"' .. esc .. '"}'
	local tmp = "/tmp/sb-scheme-set.json"
	if not write_file(tmp, body) then return false, "写临时文件失败" end
	local code = sys.exec("curl -s --max-time 5 -X PUT -H 'Content-Type: application/json' --data-binary @" .. tmp .. " -o /dev/null -w '%{http_code}' http://" .. CLASH_API .. "/proxies/" .. SCHEME_TAG .. " 2>/dev/null") or ""
	os.remove(tmp)
	code = code:gsub("%s+$", "")
	if code ~= "204" and code ~= "200" then
		return false, "clash_api 返回 HTTP " .. (code ~= "" and code or "无响应")
	end
	clash_proxies_invalidate()  -- PUT 后缓存失效（含 /proxies 文件缓存），读回 now 时重新抓
	local now = clash_scheme_now()
	if now ~= target then
		return false, "切换未生效（当前仍为 " .. (now or "未知") .. "）"
	end
	return true, nil
end

-- 只认 sing-box run（真正的服务进程）：pidof 会把 `sing-box check`
--（校验配置的短命进程，页面每次加载/保存都会起）也算进去，拿它判
--“运行中”会在 stop 后误报“进程仍在”。改读各候选 PID 的
--/proc/<pid>/cmdline，只认 argv[1] == "run" 的那个。
--注意：不用 pgrep -f 'sing-box run'——经 sh -c 调用时 sh 自身的
--命令行也含该串，pgrep 会把父 shell 也匹配上，恒为真。
local function sb_run_pid()
	local sys = require("luci.sys")
	local pids = sys.exec("pidof sing-box 2>/dev/null") or ""
	for pid in pids:gmatch("%d+") do
		local f = io.open("/proc/" .. pid .. "/cmdline", "rb")
		if f then
			local cmd = f:read("*a") or ""
			f:close()
			local args = {}
			for a in cmd:gmatch("[^%z]+") do args[#args + 1] = a end
			if args[2] == "run" then return pid end
		end
	end
	return nil
end

local function sb_running()
	return sb_run_pid() ~= nil
end

-- no_api=true 时不读 Clash API（O1：page() 渲染不阻塞在 /proxies 上），
-- 只按配置 default 推断方案；面板自身的切换/锁定流程都会同步写 default，
-- 故配置 default 与运行态一致（外部直接调 API 改选择器的罕见情况除外）。
local function current_scheme(no_api)
	local cfg = req_config()
	if not cfg then return nil end
	local idx = foreign_rule_index(cfg)
	if not idx then return nil end
	local out = cfg.route.rules[idx].outbound or ""
	if out == MANUAL_TAG then return "manual" end
	if out == "warp-masque" then return "a" end  -- 旧配置（未迁移）
	if out == "warp-quic" then return "q" end  -- 旧配置（未迁移）
	if out == "other" then return "b" end  -- 旧配置
	if out == "route-scheme" then
		-- 已迁移到开关结构：route-scheme 开关的成员只有 {manual, scheme}，
		-- 选中 scheme 时要再读一层 scheme 选择器（warp-masque/warp-quic/other）才能定 a/b/q。
		local sys = require("luci.sys")
		if not no_api and sb_running() then
			local now = clash_proxy_now("route-scheme")
			if now == "manual" then return "manual" end
			if now == "scheme" then
				local snow = clash_proxy_now(SCHEME_TAG)
				if snow == "warp-masque" then return "a" end
				if snow == "warp-quic" then return "q" end
				if snow == "other" then return "b" end
			end
		end
		-- clash_api 读不到（如服务未运行）：以开关 default 为准；
		-- default=scheme 时再以 scheme 选择器的 default 为准。
		local sel = route_switch_find(cfg, "route-scheme")
		local d = sel and sel.default or nil
		if d == "manual" then return "manual" end
		if d == "scheme" then
			local sd = scheme_default(cfg)
			if sd == "warp-masque" then return "a" end
			if sd == "warp-quic" then return "q" end
			if sd == "other" then return "b" end
		end
		return nil
	end
	if out ~= SCHEME_TAG then return nil end
	-- 国外规则指 scheme 选择器：以 clash_api 的当前选中为准
	local sys = require("luci.sys")
	if not no_api and sb_running() then
		local now = clash_scheme_now()
		if now == "warp-masque" then return "a" end
		if now == "warp-quic" then return "q" end
		if now == "other" then return "b" end
	end
	-- clash_api 读不到（如服务未运行）：以后备 default 为准
	local d = scheme_default(cfg)
	if d == "warp-masque" then return "a" end
	if d == "warp-quic" then return "q" end
	if d == "other" then return "b" end
	return nil
end

-- 分流方案自定义名称（存 UCI sing-box.main.scheme_a_name / scheme_b_name；Q 为固定名）
local function scheme_names()
	local uci = require("luci.model.uci").cursor()
	local a = uci:get("sing-box", "main", "scheme_a_name")
	local b = uci:get("sing-box", "main", "scheme_b_name")
	if not a or a == "" then a = "方案 A：国外走 warp H2" end
	if not b or b == "" then b = "方案 B：国外走订阅节点" end
	local q = "方案 Q：国外走 warp H3"
	return a, b, q
end

-- 确保 other 组含 warp-masque（方案 B 的兜底）；缺失时补上，返回是否改动
local function ensure_other_backup(cfg)
	local changed = false
	for _, ob in ipairs(cfg.outbounds or {}) do
		if ob.tag == "other" and ob.type == "urltest" then
			local has = false
			for _, m in ipairs(ob.outbounds or {}) do if m == "warp-masque" then has = true end end
			if not has then
				ob.outbounds = ob.outbounds or {}
				table.insert(ob.outbounds, "warp-masque")
				changed = true
			end
		end
	end
	return changed
end

-- 订阅自动更新是否开启（crontab 里有无刷新行）
local function sub_auto_enabled()
	local sys = require("luci.sys")
	return sys.call("grep -q 'sub-refresh-cron' /etc/crontabs/root 2>/dev/null") == 0
end

-- 自动更新日志最后一行（无日志返回 ""）
local function sub_refresh_log_tail()
	local s = read_file(SUB_CRON_LOG)
	if not s or s == "" then return "" end
	s = s:gsub("%s+$", "")
	local last = s:match("([^\n]*)$") or ""
	return last
end

-- 校验并原子替换配置；返回 true/false, errmsg
local function save_config_checked(cfg_table)
	-- O3：配置即将改写，清掉当次请求内的配置缓存，后续读取重新解析磁盘文件
	drop_req_config()
	local text = jsonc.stringify(cfg_table, true)
	if not text or text == "" then return false, "生成配置失败（JSON 序列化为空）。" end
	if #text > MAX_CONFIG then return false, "配置过大（超过 512 KiB），未保存。" end
	if not write_file(TMPFILE, text) then return false, "无法写入临时文件，未保存。" end
	local sys = require("luci.sys")
	local mode = (sys.exec("stat -c %a " .. CONFFILE .. " 2>/dev/null") or ""):gsub("%s+$", "")
	if mode ~= "" then sys.call("chmod " .. mode .. " " .. TMPFILE .. " 2>/dev/null") end
	local rc = sys.call(PROG .. " check -c " .. TMPFILE .. " >" .. CHECKOUT .. " 2>&1")
	if rc == 0 then
		sys.call("mv " .. TMPFILE .. " " .. CONFFILE)
		return true, nil
	end
	local out = read_file(CHECKOUT) or ""
	os.remove(TMPFILE)
	if #out > 2000 then out = out:sub(1, 2000) .. "……" end
	return false, "校验未通过，未写入。\n" .. out
end

-- ---------- 备份与恢复 ----------
-- 备份内容：config.json + subscriptions.json + nodes.json + UCI（方案名、自启）+ 订阅自动更新开关
-- 备份文件含 MASQUE 私钥与订阅凭证，导出后请妥善保管，勿外传。
local function build_backup()
	local uci = require("luci.model.uci").cursor()
	return {
		format = "sing-box-backup",
		version = 1,
		created_at = os.date("!%Y-%m-%dT%H:%M:%SZ"),
		config = req_config(),
		subscriptions = read_json(SUBSFILE),
		nodes = req_nodes(),
		manual_nodes = read_file(MANUAL_NODES_FILE) or "",
		uci = {
			enabled = uci:get("sing-box", "main", "enabled") or "0",
			scheme_a_name = uci:get("sing-box", "main", "scheme_a_name"),
			scheme_b_name = uci:get("sing-box", "main", "scheme_b_name"),
		},
		sub_auto = sub_auto_enabled(),
	}
end

-- ---------- 状态 ----------
-- 取 sing-box 已运行时间（busybox ps 不支持 -o etime，改读 /proc；
-- /proc/<pid>/stat 第 22 字段是启动时刻（自开机起的时钟节拍，USER_HZ=100），
-- 与 /proc/uptime 的系统开机时长相减即进程运行时长）
local function proc_uptime(pid)
	local f = io.open("/proc/" .. pid .. "/stat", "r")
	if not f then return "" end
	local s = f:read("*a")
	f:close()
	local rest = s:match(".*%) (.*)$")
	if not rest then return "" end
	local fields = {}
	for w in rest:gmatch("%S+") do fields[#fields+1] = w end
	local starttime = tonumber(fields[20])
	if not starttime then return "" end
	local up = io.open("/proc/uptime", "r")
	if not up then return "" end
	local ups = up:read("*a")
	up:close()
	local sys_up = tonumber(ups:match("^(%S+)"))
	if not sys_up then return "" end
	local secs = math.floor(sys_up - starttime / 100)
	if secs < 0 then secs = 0 end
	local d = math.floor(secs / 86400)
	local h = math.floor(secs % 86400 / 3600)
	local m = math.floor(secs % 3600 / 60)
	local sec = secs % 60
	if d > 0 then return string.format("%d天%d小时%d分", d, h, m) end
	if h > 0 then return string.format("%d小时%d分", h, m) end
	if m > 0 then return string.format("%d分%d秒", m, sec) end
	return string.format("%d秒", sec)
end

-- 前向声明：get_state() 在 manual_is_locked 的定义之前就用到它
--（Lua 的 local 只在声明之后可见；同 get_manual_nodes_list / rebuild_outbounds 的做法）
local manual_is_locked

local function get_state(no_api)
	local uci = require("luci.model.uci").cursor()
	local sys = require("luci.sys")
	local running = sb_running()
	local pid = ""
	local uptime = ""
	if running then
		pid = sb_run_pid() or ""
		uptime = proc_uptime(pid)
	end
	local sb_version = ""
	local enabled = uci:get("sing-box", "main", "enabled") or "0"
	local user = uci:get("sing-box", "main", "user") or "root"
	local conffile = uci:get("sing-box", "main", "conffile") or CONFFILE
	local md5 = (sys.exec("md5sum " .. conffile .. " 2>/dev/null") or ""):match("^(%x+)") or ""
	local socks = sys.call("(ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | grep -q '127.0.0.1:1080'") == 0
	local tun0 = sys.call("ip link show tun0 >/dev/null 2>&1") == 0
	-- 慢调用缓存（10991 调查：面板每次请求 get_state() 都起 sing-box check 约 0.80s、
	-- version 约 0.43s，pgrep 偶尔看到两个 sing-box 进程；AP 面板同款做法）：
	-- check 结果只与配置内容有关，按配置 md5 缓存；version 只与二进制有关，
	-- 按二进制 mtime 缓存；配置／二进制一变即自动失效重跑。
	local chk = read_json(CHECK_CACHE) or {}
	local check_ok
	if md5 ~= "" and chk.md5 == md5 and chk.check_ok ~= nil then
		check_ok = chk.check_ok
	else
		check_ok = sys.call(PROG .. " check -c " .. conffile .. " >/dev/null 2>&1") == 0
		chk.md5 = md5
		chk.check_ok = check_ok
		write_file(CHECK_CACHE, jsonc.stringify(chk))
	end
	-- 二进制 mtime 用 nixio.fs.stat 取（主路由无 stat 命令，与 AP 面板同款做法；
	-- 取不到时退化为“有缓存版本即复用”）。
	local ver_mtime = nil
	do
		local ok_nix, nixio = pcall(require, "nixio")
		if ok_nix and nixio and nixio.fs and nixio.fs.stat then
			local stt = nixio.fs.stat(PROG)
			if stt then ver_mtime = stt.mtime end
		end
	end
	if tostring(chk.ver_mtime) == tostring(ver_mtime) and chk.version and chk.version ~= "" then
		sb_version = chk.version
	else
		sb_version = (sys.exec(PROG .. " version 2>/dev/null") or ""):match("([^\n]*)") or ""
		chk.ver_mtime = ver_mtime
		chk.version = sb_version
		write_file(CHECK_CACHE, jsonc.stringify(chk))
	end
	-- O3：config.json 一次请求只解析一次（conffile 为默认路径时走请求内缓存；
	-- 自定义 conffile 路径时仍直接读，避免缓存串路径）
	local config_text, cfg
	if conffile == CONFFILE then
		config_text = req_config_text()
		cfg = req_config()
	else
		config_text = read_file(conffile) or ""
		cfg = read_json(conffile)
	end
	local n_out = 0
	local n_rules = 0
	local default_out = ""
	if cfg then
		if cfg.outbounds then n_out = #cfg.outbounds end
		if cfg.route and cfg.route.rules then n_rules = #cfg.route.rules end
		if cfg.route then default_out = cfg.route.final or "" end
	end
	-- 延迟：只读缓存，不阻塞页面（Clash 式：后台异步刷新，见 trigger_latency_refresh / try_finish_latency）
	local lat_google, lat_yt, lat_baidu, lat_github = "", "", "", ""
	local lat_doc = read_json(LAT_CACHE)
	if lat_doc then
		lat_google = lat_doc.google or ""
		lat_yt = lat_doc.youtube or ""
		lat_baidu = lat_doc.baidu or ""
		lat_github = lat_doc.github or ""
	end
	local scheme_a_name, scheme_b_name, scheme_q_name = scheme_names()
	return {
		running = running, pid = pid, uptime = uptime, sb_version = sb_version,
		enabled = enabled, user = user, conffile = conffile, md5 = md5,
		socks = socks, tun0 = tun0, check_ok = check_ok, config_text = config_text,
		n_out = n_out, n_rules = n_rules, default_out = default_out,
		lat_google = lat_google, lat_yt = lat_yt, lat_baidu = lat_baidu, lat_github = lat_github,
		scheme = current_scheme(no_api), sub_auto = sub_auto_enabled(),
		manual_locked = manual_is_locked(cfg),
		sub_log = sub_refresh_log_tail(),
		scheme_a_name = scheme_a_name, scheme_b_name = scheme_b_name, scheme_q_name = scheme_q_name,
	}
end

-- 后台测延迟（Clash 式异步：页面先出，数字随后填）
-- 触发方式：detached shell 跑 4 个并行 curl（& + wait，总耗时取最慢一个，约 8 秒内），
-- 结果写临时文件，完成后 touch done 标记；请求里由 try_finish_latency 组装写缓存。
-- 不用 fork（uhttpd 下 fork 会复制 stdout 缓冲，子进程退出时可能把 HTTP 内容重复写出）。
-- 临时文件：/tmp/sb-lat-g/y/b/h（各站 time_total），/tmp/sb-lat-done（完成标记）
local LAT_TMP = "/tmp/sb-lat-"
local LAT_DONE = "/tmp/sb-lat-done"
local function trigger_latency_refresh()
	local sys = require("luci.sys")
	-- 锁文件防并发刷新（30 秒过期）
	local f = io.open(LAT_LOCK, "r")
	if f then
		local t = tonumber((f:read("*a") or ""):match("%d+"))
		f:close()
		if t and (os.time() - t) < 30 then return false end
	end
	if not write_file(LAT_LOCK, tostring(os.time())) then return false end
	sys.call(
		"( rm -f " .. LAT_TMP .. "g " .. LAT_TMP .. "y " .. LAT_TMP .. "b " .. LAT_TMP .. "h " .. LAT_DONE .. "; " ..
		"curl -o /dev/null -s -w '%{time_total}' --socks5-hostname 127.0.0.1:1080 --max-time 8 https://www.google.com/generate_204 2>/dev/null > " .. LAT_TMP .. "g & " ..
		"curl -o /dev/null -s -w '%{time_total}' --socks5-hostname 127.0.0.1:1080 --max-time 8 https://www.youtube.com/ 2>/dev/null > " .. LAT_TMP .. "y & " ..
		"curl -o /dev/null -s -w '%{time_total}' --max-time 8 https://www.baidu.com/ 2>/dev/null > " .. LAT_TMP .. "b & " ..
		"curl -o /dev/null -s -w '%{time_total}' --socks5-hostname 127.0.0.1:1080 --max-time 8 https://github.com/ 2>/dev/null > " .. LAT_TMP .. "h & wait; " ..
		"touch " .. LAT_DONE .. " ) >/dev/null 2>&1 &")
	return true
end

-- 后台刷新完成时（done 标记存在），把临时文件组装成缓存并清理；
-- 读完临时文件后二次确认 done 标记还在（防两个轮询并发，一个已处理完删了文件，
-- 另一个读到空值又把好缓存覆盖掉）。未完成返回 nil。
local function try_finish_latency()
	local f = io.open(LAT_DONE, "r")
	if not f then return nil end
	f:close()
	local function rd(path)
		local s = read_file(path) or ""
		return (s:gsub("%s+$", ""))
	end
	local doc = { google = rd(LAT_TMP .. "g"), youtube = rd(LAT_TMP .. "y"), baidu = rd(LAT_TMP .. "b"), github = rd(LAT_TMP .. "h"), ts = os.time() }
	f = io.open(LAT_DONE, "r")
	if not f then return nil end
	f:close()
	os.remove(LAT_DONE)
	os.remove(LAT_TMP .. "g")
	os.remove(LAT_TMP .. "y")
	os.remove(LAT_TMP .. "b")
	os.remove(LAT_TMP .. "h")
	os.remove(LAT_LOCK)
	write_file(LAT_CACHE, jsonc.stringify(doc))
	return doc
end

-- 网络健康探针（状态文字，非红绿灯告警：IPv6 直连 Cloudflare 常年被墙不通，
-- 亮红灯会永久红灯；只显示每路通/不通 + 延迟，供人判断）。
-- 触发方式：detached shell 跑 4 个并行 curl（& + wait，总耗时取最慢一个，约 8 秒内），
-- 结果写临时文件，完成后 touch done 标记；traffic 轮询里由 try_finish_health 组装写缓存。
-- 不用 fork（uhttpd 下 fork 会复制 stdout 缓冲，见 trigger_latency_refresh）。
-- 临时文件：/tmp/sb-health-a/b/c/d（各路 "http_code time_total"），/tmp/sb-health-done（完成标记）
-- 全局函数（不加 local）：action() 的 upvalue 已满 58/60，全局查找不占 upvalue（同 trigger_ping_refresh）。
-- 探针（curl -w 输出 http_code：000/失败或非 2xx/3xx 一律记不通，只认 2xx/3xx 为通）：
--   a IPv6 直连百度（预期通）、b IPv6 直连 Cloudflare（预期不通，GFW 墙）、
--   c IPv4 经代理 Cloudflare（走 sing-box SOCKS 127.0.0.1:1080，预期通）、d IPv4 直连百度（对照）。
function trigger_health_refresh()
	local sys = require("luci.sys")
	-- 锁文件防并发刷新（30 秒过期）
	local f = io.open(HEALTH_LOCK, "r")
	if f then
		local t = tonumber((f:read("*a") or ""):match("%d+"))
		f:close()
		if t and (os.time() - t) < 30 then return false end
	end
	if not write_file(HEALTH_LOCK, tostring(os.time())) then return false end
	sys.call(
		"( rm -f " .. HEALTH_TMP .. "a " .. HEALTH_TMP .. "b " .. HEALTH_TMP .. "c " .. HEALTH_TMP .. "d " .. HEALTH_DONE .. "; " ..
		"curl -6 -o /dev/null -s -w '%{http_code} %{time_total}' --max-time 5 https://www.baidu.com/ 2>/dev/null > " .. HEALTH_TMP .. "a & " ..
		"curl -6 -o /dev/null -s -w '%{http_code} %{time_total}' --max-time 5 https://www.cloudflare.com/ 2>/dev/null > " .. HEALTH_TMP .. "b & " ..
		"curl -4 -o /dev/null -s -w '%{http_code} %{time_total}' --socks5-hostname 127.0.0.1:1080 --max-time 8 https://www.cloudflare.com/ 2>/dev/null > " .. HEALTH_TMP .. "c & " ..
		"curl -4 -o /dev/null -s -w '%{http_code} %{time_total}' --max-time 5 https://www.baidu.com/ 2>/dev/null > " .. HEALTH_TMP .. "d & wait; " ..
		"touch " .. HEALTH_DONE .. " ) >/dev/null 2>&1 &")
	return true
end

-- 后台探针完成时（done 标记存在），把临时文件组装成缓存并清理；
-- 读完临时文件后二次确认 done 标记还在（防并发覆盖，见 try_finish_latency）。未完成返回 nil。
-- 返回 { v6_baidu = "0.28" 或 "", v6_cf = ..., v4_proxy_cf = ..., v4_baidu = ..., ts = ... }（"" = 不通）。
function try_finish_health()
	local f = io.open(HEALTH_DONE, "r")
	if not f then return nil end
	f:close()
	local function rd(path)
		local s = read_file(path) or ""
		s = s:gsub("%s+$", "")
		local code, t = s:match("^(%d+)%s+([%d%.]+)$")
		code = tonumber(code)
		if code and code >= 200 and code < 400 and t then return t end
		return ""
	end
	local doc = { v6_baidu = rd(HEALTH_TMP .. "a"), v6_cf = rd(HEALTH_TMP .. "b"), v4_proxy_cf = rd(HEALTH_TMP .. "c"), v4_baidu = rd(HEALTH_TMP .. "d"), ts = os.time() }
	f = io.open(HEALTH_DONE, "r")
	if not f then return nil end
	f:close()
	os.remove(HEALTH_DONE)
	os.remove(HEALTH_TMP .. "a")
	os.remove(HEALTH_TMP .. "b")
	os.remove(HEALTH_TMP .. "c")
	os.remove(HEALTH_TMP .. "d")
	os.remove(HEALTH_LOCK)
	write_file(HEALTH_CACHE, jsonc.stringify(doc))
	return doc
end

-- traffic 轮询用的健康快照（全局函数：action() 里只调它，不直接碰 HEALTH_CACHE/HEALTH_TTL，
-- 否则两个 chunk 局部常量会各占一个 action() upvalue，58/60 将顶满 60/60）。
-- 后台探针已完成的组装进缓存；缓存过期（60 秒）时触发一次后台刷新，约 8 秒后下一轮 poll 带回新值。
function health_for_traffic()
	local health = try_finish_health() or read_json(HEALTH_CACHE)
	if not health or not health.ts or (os.time() - health.ts) >= HEALTH_TTL then
		trigger_health_refresh()
	end
	return health or { v6_baidu = "", v6_cf = "", v4_proxy_cf = "", v4_baidu = "", ts = 0 }
end

-- ping 兜底（节点无代理延迟时，显示服务器 ICMP ping，供参考；不代表节点可用）
-- 全局函数（不加 local）：action() 的 upvalue 已满 59/60，全局查找不占 upvalue（同 sub_ua_arg）。
-- 触发方式：detached shell 并行 ping（-I pppoe-wan 走直连 WAN，绕过 TUN；
-- 直接 ping 会被 TUN 截答、约 1ms 假值，2026-11-30 实测），结果写临时文件，
-- 完成后 touch done 标记；请求里由 try_finish_ping 组装写缓存。
-- 不用 fork（uhttpd 下 fork 会复制 stdout 缓冲，见 trigger_latency_refresh）。
-- 临时文件：/tmp/sb-ping-<序号>（序号与清单文件行号对应）；清单：/tmp/sb-ping-list（每行一个 server）
function trigger_ping_refresh(servers)
	local sys = require("luci.sys")
	-- 锁文件防并发刷新（30 秒过期）
	local f = io.open(PING_LOCK, "r")
	if f then
		local t = tonumber((f:read("*a") or ""):match("%d+"))
		f:close()
		if t and (os.time() - t) < 30 then return false end
	end
	if not write_file(PING_LOCK, tostring(os.time())) then return false end
	-- 清单文件（每行一个 server，供 try_finish_ping 按序号取回）
	if not write_file(PING_LIST, table.concat(servers, "\n") .. "\n") then return false end
	local cmds = { "( rm -f " .. PING_TMP .. "* " .. PING_DONE .. ";" }
	for i, s in ipairs(servers) do
		-- 单次 ping、超时 3 秒；取 time= 后的毫秒数；失败则文件为空（该 server 无 ping 值）
		cmds[#cmds + 1] = "ping -I " .. PING_WAN .. " -c 1 -W 3 '" .. s:gsub("'", "'\\''") .. "' 2>/dev/null | awk -F'time=' '/time=/{print $2}' | cut -d' ' -f1 > " .. PING_TMP .. i .. " &"
	end
	cmds[#cmds + 1] = "wait; touch " .. PING_DONE .. " ) >/dev/null 2>&1 &"
	sys.call(table.concat(cmds, " "))
	return true
end

-- 后台 ping 完成时（done 标记存在），把临时文件组装成缓存并清理；
-- 读完临时文件后二次确认 done 标记还在（防并发覆盖，见 try_finish_latency）。
-- 返回 {server=ms}（ms 取整；失败/无响应的 server 不在表里）。未完成返回 nil。
function try_finish_ping()
	local f = io.open(PING_DONE, "r")
	if not f then return nil end
	f:close()
	local list = read_file(PING_LIST) or ""
	local ping = {}
	local n = 0
	for s in list:gmatch("[^\n]+") do
		n = n + 1
		local raw = read_file(PING_TMP .. n) or ""
		local ms = tonumber((raw:gsub("%s+$", "")))
		if s ~= "" and ms then ping[s] = math.floor(ms + 0.5) end
	end
	f = io.open(PING_DONE, "r")
	if not f then return nil end
	f:close()
	os.remove(PING_DONE)
	os.remove(PING_LIST)
	for i = 1, n do os.remove(PING_TMP .. i) end
	os.remove(PING_LOCK)
	write_file(PING_CACHE, jsonc.stringify({ ts = os.time(), ping = ping }))
	return ping
end

-- 需 ping 的服务器：有 clash_lat（urltest 已跑过）但该节点无代理延迟的节点，按 server 去重，封顶 PING_MAX_SERVERS。
-- latmap 为空（urltest 未跑）时返回空表，不触发 ping（避免对全部节点 ping）。
function ping_servers(nodes_doc, latmap)
	if not nodes_doc or not nodes_doc.nodes then return {} end
	if not latmap or not next(latmap) then return {} end
	local seen, list = {}, {}
	for _, n in ipairs(nodes_doc.nodes) do
		if n.server and n.server ~= "" and not latmap[n.tag] then
			if not seen[n.server] then
				seen[n.server] = true
				list[#list + 1] = n.server
				if #list >= PING_MAX_SERVERS then break end
			end
		end
	end
	return list
end

-- ping 兜底：返回 {server=ms}；必要时触发后台刷新（异步，页面不阻塞）。
-- servers：ping_servers() 的结果；latmap：当前代理延迟表。
function ping_lat_for_page(servers, latmap)
	local ping = try_finish_ping()  -- 后台已完成的组装进缓存并返回新表；未完成返回 nil
	if ping then return ping end
	local doc = read_json(PING_CACHE)
	local now = os.time()
	local fresh = doc and doc.ts and (now - doc.ts) < PING_TTL
	if not fresh and servers and #servers > 0 then
		trigger_ping_refresh(servers)
	end
	if doc and doc.ping then return doc.ping end
	return {}
end

-- ---------- 节点 ----------
local function get_nodes()
	local doc = req_nodes()
	if not doc then return nil end
	return doc
end

-- 节点 tag -> 订阅名（nodes.json 的 nodes[] 里有 sub 字段；节点名本身不可靠，
-- 如 fy 节点是订阅原始名 "🇲🇴 澳门｜MO 02"，不带 fy- 前缀，不能靠名字前缀判断订阅）
-- O3：nodes.json 一次请求只建一次映射（随 req_nodes 缓存，写 nodes.json 时连同清掉）
local function node_sub_map()
	if _req_submap then return _req_submap end
	local doc = req_nodes()
	local m = {}
	if doc and doc.nodes then
		for _, n in ipairs(doc.nodes) do
			if n.tag and n.sub and n.sub ~= "" then m[n.tag] = n.sub end
		end
	end
	_req_submap = m
	return m
end

-- clash_api 测速（服务运行时）：返回 {tag=ms}（urltest 组延迟）
local function clash_latency()
	local doc = clash_proxies_doc()
	if not doc then return nil end
	local lat = {}
	for tag, p in pairs(doc.proxies) do
		if p.history and p.history[1] and p.history[1].delay then
			lat[tag] = p.history[1].delay
		end
	end
	return lat
end

-- 地区组 now 解析（GFW P0/P1，2026-11-30）：地区组是 urltest over 协议子组，
-- 其 now 可能指向子组 tag（如 hk-vless），此时沿子组再取一层 now 得到真实节点。
-- 判定用“目标自身有 now 字段”而不是 type 字符串（节点条目无 now 字段）。
-- 返回 (真实节点 now, 延迟历史)：延迟优先取子组 history，子组无 history 时回落父组。
local function resolve_group_now(doc, name)
	local p = doc and doc.proxies and doc.proxies[name]
	if not p then return nil, nil end
	local now = p.now
	if type(now) == "string" and now ~= "" then
		local sub = doc.proxies[now]
		if sub and sub.now and sub.now ~= "" then
			local hist = (sub.history and #sub.history > 0) and sub.history or p.history
			return sub.now, hist
		end
	end
	return now, p.history
end

-- 各 urltest 组当前选中的节点（Clash API /proxies 的 now 字段）
local function clash_groups()
	local doc = clash_proxies_doc()
	if not doc then return nil end
	local groups = {}
	local names = { "us", "hk", "jp", "tw", "sg", "other", "apro" }
	local submap = node_sub_map()
	for _, name in ipairs(names) do
		local p = doc.proxies[name]
		if p then
			local now, hist = resolve_group_now(doc, name)
			local delay = nil
			if hist and hist[1] then
				delay = hist[1].delay
			end
			-- now 一律返回（节点页表与状态页摘要都显示 now；history 为空时 delay 为 nil，
			-- 两处都显示“测速中…”，不再一处藏节点、一处显示）
			groups[#groups + 1] = { name = name, now = now or "", delay = delay, sub = submap[now or ""] or "" }
		end
	end
	return groups
end

-- 推荐节点：每组按延迟历史平均延迟最低且稳定者；不达标则该组无推荐，不回落 now。
-- doc：/proxies 文档；tags：延迟历史文件 tags 段；submap：tag->订阅映射（nodes.json）。
-- 入选门槛：成功测速 >= 3 次、成功率 >= 70%、且最近一次样本成功（当前没死）。
-- 只考虑订阅节点（submap 里有归属的）；warp-masque 等非订阅出站不参与。
-- 平均延迟取整（ms）。返回 { [组名] = { node=..., avg=..., ok=..., n=..., sub=... } }；
-- 无推荐的组不在表里。
local RECOMM_MIN_OK = 3
local RECOMM_MIN_RATE = 0.7
-- 展平组成员（GFW P0/P1，2026-11-30）：地区组 all 里可能含协议子组 tag，
-- 沿子组展平成节点 tag 列表（子组在 doc.proxies 里有自己的 all）；seen 防循环嵌套。
local function flatten_group_members(doc, name, seen)
	seen = seen or {}
	if seen[name] then return {} end
	seen[name] = true
	local out = {}
	local p = doc and doc.proxies and doc.proxies[name]
	if not p or type(p.all) ~= "table" then return out end
	for _, m in ipairs(p.all) do
		local sub = doc.proxies[m]
		if sub and type(sub.all) == "table" then
			for _, x in ipairs(flatten_group_members(doc, m, seen)) do out[#out + 1] = x end
		else
			out[#out + 1] = m
		end
	end
	return out
end
local function group_recommendations(doc, tags, submap)
	local recs = {}
	if type(doc) ~= "table" or type(doc.proxies) ~= "table" then return recs end
	if type(tags) ~= "table" then tags = {} end
	if type(submap) ~= "table" then submap = {} end
	for _, g in ipairs({ "us", "hk", "jp", "tw", "sg", "other", "apro" }) do
		local members = flatten_group_members(doc, g)
		local best = nil
		for _, m in ipairs(members) do
			if submap[m] then
				local list = tags[m]
				if type(list) == "table" and #list > 0 then
					local n, ok, sum = 0, 0, 0
					for _, s in ipairs(list) do
						n = n + 1
						if s.d ~= nil then ok = ok + 1 sum = sum + s.d end
					end
					local last = list[#list]
					if ok >= RECOMM_MIN_OK and last and last.d ~= nil and (ok / n) >= RECOMM_MIN_RATE then
						local avg = math.floor(sum / ok + 0.5)
						if not best or avg < best.avg or (avg == best.avg and ok > best.ok) then
							best = { node = m, avg = avg, ok = ok, n = n, sub = submap[m] }
						end
					end
				end
			end
		end
		if best then recs[g] = best end
	end
	return recs
end

-- 推荐节点合并（供 traffic 动作）：把 group_recommendations 的结果并进 groups，
-- 每组加 rec/rec_avg/rec_n/rec_ok/rec_sub；不达标的组无推荐字段。
-- 注意：action() 的 upvalue 已满 60（Lua 5.1 上限），此处必须用模块级函数
-- （全局查找，不占 upvalue），合并循环不能直接写进 action() 里。
function merge_recommendations(groups, lat_hist)
	local recs = group_recommendations(clash_proxies_doc(), lat_hist, node_sub_map())
	for _, g in ipairs(groups) do
		local r = recs[g.name]
		if r then
			g.rec = r.node
			g.rec_avg = r.avg
			g.rec_n = r.n
			g.rec_ok = r.ok
			g.rec_sub = r.sub
		end
	end
end

-- 状态页摘要（合并后）：方案出口实际节点 + AI（us 组）当前节点。
-- 与节点页“当前选中节点”表同源（都取 clash_groups() 的 now），两处说法一致。
-- groups 为 clash_groups() 的返回值；scheme_now 为 clash_scheme_now() 的返回值。
-- 返回 { scheme_kind="group"|"warp", scheme_label, scheme_node, scheme_sub, scheme_delay,
--         ai_label="跟随方案"|"手动锁定"|"美国组", ai_node, ai_sub, ai_delay }；缺关键数据时返回 nil。
-- scheme_sub/ai_sub 取自对应组的 sub（nodes.json 的 tag->订阅映射，与节点页表同源）；
-- scheme=warp-masque/warp-quic 时 scheme_sub 为 ""（warp 不是订阅节点，不画徽章）。
-- AI 组域名列表（从 config.json 的 AI 规则读，含 openai.com 的那条就是 AI 规则；改配置后下次 traffic 轮询自动带回新列表）
local function ai_domains_from_cfg()
	local cfg = req_config()
	if not cfg or not cfg.route or not cfg.route.rules then return {} end
	for _, r in ipairs(cfg.route.rules) do
		if r.domain_suffix and r.outbound == "route-us" then
			for _, d in ipairs(r.domain_suffix) do
				if d == "openai.com" then return r.domain_suffix end
			end
		end
	end
	return {}
end

local function clash_summary(groups, scheme_now)
	if type(groups) ~= "table" or scheme_now == nil or scheme_now == "" then return nil end
	local by_name = {}
	for _, g in ipairs(groups) do by_name[g.name] = g end
	local s = {}
	if scheme_now == "warp-masque" or scheme_now == "warp-quic" then
		s.scheme_kind = "warp"
		s.scheme_label = scheme_now
		s.scheme_node = scheme_now
		s.scheme_sub = ""
		s.scheme_delay = nil
	else
		local g = by_name[scheme_now]
		if not g then return nil end
		local label = ({us="美国",hk="香港",jp="日本",tw="台湾",sg="新加坡",other="其他",apro="apro"})[scheme_now] or scheme_now
		s.scheme_kind = "group"
		s.scheme_label = label .. "组"
		s.scheme_node = (g.now ~= nil and g.now ~= "") and g.now or "—"
		s.scheme_sub = g.sub or ""
		s.scheme_delay = g.delay
	end
	-- AI 跟随方案：route-us 已改指 scheme，AI 实际走 scheme 的当前出口；
	-- us 组只剩延迟探针，不再是 AI 的路径。
	local ru = clash_proxy_now("route-us")
	if ru == "scheme" then
		s.ai_label = "跟随方案"
		if scheme_now == "warp-masque" or scheme_now == "warp-quic" then
			s.ai_node = scheme_now
			s.ai_sub = ""
			s.ai_delay = (by_name[scheme_now] and by_name[scheme_now].delay) or nil
		else
			local g = by_name[scheme_now]
			if g then
				s.ai_node = (g.now ~= nil and g.now ~= "") and g.now or "—"
				s.ai_sub = g.sub or ""
				s.ai_delay = g.delay
			else
				s.ai_node = scheme_now
				s.ai_sub = ""
				s.ai_delay = nil
			end
		end
	elseif ru == "manual" then
		s.ai_label = "手动锁定"
		local m = clash_proxy_now("manual")
		s.ai_node = (m ~= nil and m ~= "") and m or "—"
		s.ai_sub = ""
		s.ai_delay = nil
	else
		local us = by_name["us"]
		if not us then return nil end
		s.ai_label = "美国组"
		s.ai_node = (us.now ~= nil and us.now ~= "") and us.now or "—"
		s.ai_sub = us.sub or ""
		s.ai_delay = us.delay
	end
	s.ai_domains = ai_domains_from_cfg()
	return s
end

-- 实时连接（Clash API /connections）：每条连接的来源、目标与所走代理
local function clash_connections()
	local doc = clash_connections_doc()
	if not doc then return nil end
	local list = {}
	local submap = node_sub_map()
	local latmap = clash_latency() or {}
	for _, c in ipairs(doc.connections) do
		local m = c.metadata or {}
		local chains = c.chains or {}
		-- 订阅：取链路第一个出站（实际节点名）在 nodes.json 里的订阅归属；
		-- direct / warp-masque 不是订阅节点，订阅为空
		local sub = ""
		if chains[1] then sub = submap[chains[1]] or "" end
		-- 节点延迟：取链路第一个出站的 urltest 延迟（clash_api 的 history）；
		-- direct 无延迟数据，显示 —
		local lat = nil
		if chains[1] then lat = latmap[chains[1]] end
		list[#list + 1] = {
			src = (m.sourceIP or "") .. ":" .. tostring(m.sourcePort or ""),
			dst = (m.host ~= "" and m.host or m.destinationIP or "") .. ":" .. tostring(m.destinationPort or ""),
			proxy = table.concat(chains, " → "),
			sub = sub,
			lat = lat,
			down = c.download or 0,
			up = c.upload or 0,
		}
	end
	-- 按下载量倒序，后端最多返回 200 条（前端默认只显示前 30 条，搜索时在全部 200 条里过滤）
	table.sort(list, function(a, b) return (a.down + a.up) > (b.down + b.up) end)
	while #list > 200 do table.remove(list) end
	return list
end

-- ---------- 按站点流量（功能 3 瘦版：过去 1 小时 Top 10） ----------
-- 复用 runtime 5 秒轮询已拉到的 /connections 文档：每轮按连接 id 算增量，
-- 累加到 host 桶里；只留 1 小时窗口（超时的桶清掉），取前 10 名。
-- 采样口径：连接在两次轮询之间关掉、不足 5 秒的短连接可能漏计；
-- 用 downloadTotal/uploadTotal 的增量减已归因量，余数记为“短连接/未归因”，
-- 总量以运行数据为准。首轮只记基线不归因（活连接此前累计的字节不算进本小时）。
-- 文件封顶：host 桶最多 100 个（去最小的），文件超 100KB 时丢最小的桶。
local TRAFFIC_ACCUM_MAX_HOSTS = 100
local TRAFFIC_ACCUM_WINDOW = 3600
local function traffic_accum_tick(doc)
	if not doc or not doc.connections then return end
	local acc = read_json(TRAFFIC_ACCUM_FILE)
	if type(acc) ~= "table" then acc = {} end
	acc.hosts = type(acc.hosts) == "table" and acc.hosts or {}
	acc.last = type(acc.last) == "table" and acc.last or {}
	acc.totals = type(acc.totals) == "table" and acc.totals or {}
	local now = os.time()
	local dl_total = tonumber(doc.downloadTotal)
	local ul_total = tonumber(doc.uploadTotal)
	local first = (acc.totals.dl == nil or acc.totals.ul == nil)
	local dl_delta_total, ul_delta_total = 0, 0
	if not first and dl_total and ul_total then
		dl_delta_total = dl_total - (tonumber(acc.totals.dl) or 0)
		ul_delta_total = ul_total - (tonumber(acc.totals.ul) or 0)
		if dl_delta_total < 0 or ul_delta_total < 0 then
			-- 计数器重置（服务重启），本轮只记基线
			first = true
			dl_delta_total, ul_delta_total = 0, 0
		end
	end
	local attr_dl, attr_ul = 0, 0
	local new_last = {}
	for _, c in ipairs(doc.connections) do
		local id = c.id or ""
		if id ~= "" then
			local d = tonumber(c.download) or 0
			local u = tonumber(c.upload) or 0
			new_last[id] = { d = d, u = u }
			if not first then
				local prev = acc.last[id]
				if prev then
					local pd = tonumber(prev.d) or 0
					local pu = tonumber(prev.u) or 0
					local dd = d - pd
					local du = u - pu
					if dd < 0 then dd = d end  -- id 复用或计数回绕，按当前值计
					if du < 0 then du = u end
					if dd > 0 or du > 0 then
						attr_dl = attr_dl + dd
						attr_ul = attr_ul + du
						local m = c.metadata or {}
						local host = (m.host and m.host ~= "") and m.host or (m.destinationIP or "")
						if host == "" then host = "（未知）" end
						local b = acc.hosts[host]
						if type(b) ~= "table" then b = { d = 0, u = 0, ts = now } acc.hosts[host] = b end
						b.d = (tonumber(b.d) or 0) + dd
						b.u = (tonumber(b.u) or 0) + du
						b.ts = now
					end
				end
				-- 本轮新出现的连接：此前字节未知，不归因（下轮起算增量）
			end
		end
	end
	-- 未归因余数（短连接漏计的部分）单独记一桶，总量对得上
	if not first then
		local rem_dl = dl_delta_total - attr_dl
		local rem_ul = ul_delta_total - attr_ul
		if rem_dl > 0 or rem_ul > 0 then
			local b = acc.hosts["（短连接/未归因）"]
			if type(b) ~= "table" then b = { d = 0, u = 0, ts = now } acc.hosts["（短连接/未归因）"] = b end
			if rem_dl > 0 then b.d = (tonumber(b.d) or 0) + rem_dl end
			if rem_ul > 0 then b.u = (tonumber(b.u) or 0) + rem_ul end
			b.ts = now
		end
	end
	-- 清 1 小时窗口外的桶
	for host, b in pairs(acc.hosts) do
		if type(b) ~= "table" or (now - (tonumber(b.ts) or 0)) > TRAFFIC_ACCUM_WINDOW then
			acc.hosts[host] = nil
		end
	end
	-- host 桶封顶：去字节最小的
	local n = 0
	for _ in pairs(acc.hosts) do n = n + 1 end
	while n > TRAFFIC_ACCUM_MAX_HOSTS do
		local min_host, min_total = nil, nil
		for host, b in pairs(acc.hosts) do
			local t = (tonumber(b.d) or 0) + (tonumber(b.u) or 0)
			if not min_total or t < min_total then min_host, min_total = host, t end
		end
		if not min_host then break end
		acc.hosts[min_host] = nil
		n = n - 1
	end
	acc.last = new_last
	if dl_total and ul_total then acc.totals = { dl = dl_total, ul = ul_total } end
	acc.ts = now
	write_file(TRAFFIC_ACCUM_FILE, jsonc.stringify(acc))
end

-- 过去 1 小时 Top 10 站点（供 runtime 动作回给页面）
local function traffic_top_hosts()
	local acc = read_json(TRAFFIC_ACCUM_FILE)
	if type(acc) ~= "table" or type(acc.hosts) ~= "table" then return {} end
	local now = os.time()
	local list = {}
	for host, b in pairs(acc.hosts) do
		if type(b) == "table" and (now - (tonumber(b.ts) or 0)) <= TRAFFIC_ACCUM_WINDOW then
			list[#list + 1] = { host = host, down = tonumber(b.d) or 0, up = tonumber(b.u) or 0 }
		end
	end
	table.sort(list, function(a, b) return (a.down + a.up) > (b.down + b.up) end)
	while #list > 10 do table.remove(list) end
	return list
end

-- ---------- 运行数据（Clash 面板同款） ----------
-- /proc/<pid>/stat 第 14/15 字段是 utime/stime（时钟节拍，USER_HZ=100）
local function proc_stat_fields(pid)
	local f = io.open("/proc/" .. pid .. "/stat", "r")
	if not f then return nil end
	local s = f:read("*a")
	f:close()
	local rest = s:match(".*%) (.*)$")
	if not rest then return nil end
	local fields = {}
	for w in rest:gmatch("%S+") do fields[#fields+1] = w end
	return tonumber(fields[12]), tonumber(fields[13])
end

-- /proc/stat 首行 cpu 各字段之和（全部核的总时钟节拍）
local function total_cpu_ticks()
	local f = io.open("/proc/stat", "r")
	if not f then return nil end
	local line = f:read("*l")
	f:close()
	if not line then return nil end
	local total = 0
	for w in line:gmatch("%d+") do total = total + tonumber(w) end
	return total
end

local function num_cpus()
	local n = 0
	local f = io.open("/proc/cpuinfo", "r")
	if f then
		for line in f:lines() do
			if line:match("^processor%s*:") then n = n + 1 end
		end
		f:close()
	end
	if n == 0 then n = 1 end
	return n
end

-- sing-box 进程 CPU%（两次采样算，与 top 同口径：单核满载=100%）。
-- 顺序：先读旧采样，再写新采样，最后算差值。首次调用无旧采样，返回 nil（下次轮询即有数）；
-- 进程重启后节拍归零（差值为负），返回 nil 一次。
local function singbox_cpu_pct(pid)
	local ut, st = proc_stat_fields(pid)
	local total = total_cpu_ticks()
	if not ut or not st or not total then return nil end
	local prev = read_json(CPU_CACHE)
	local cur = {utime = ut, stime = st, total = total, ts = os.time()}
	write_file(CPU_CACHE, jsonc.stringify(cur))
	if not prev or not prev.utime or not prev.stime or not prev.total then return nil end
	local dproc = (ut + st) - (prev.utime + prev.stime)
	local dtotal = total - prev.total
	if dproc < 0 or dtotal <= 0 then return nil end
	local pct = dproc / dtotal * 100 * num_cpus()
	if pct < 0 then pct = 0 end
	return pct
end

-- 内存：/proc/<pid>/status 的 VmRSS（KB）
local function singbox_mem_kb(pid)
	local f = io.open("/proc/" .. pid .. "/status", "r")
	if not f then return nil end
	for line in f:lines() do
		local v = line:match("^VmRSS:%s*(%d+)")
		if v then f:close() return tonumber(v) end
	end
	f:close()
	return nil
end

-- 运行数据：Clash API 总量 + 连接数 + 进程内存/CPU + 系统负载
-- （改走共享的 /connections 解析文档：总量/连接数与累加共用一次解析，
-- 不再字符串匹配；顺手跑功能 3 瘦版的按站点累加）
local function runtime_stats()
	local pid = sb_run_pid()
	if not pid then return {running = false} end
	local doc = clash_connections_doc()
	local down_total, up_total, conn_count = nil, nil, 0
	if doc then
		down_total = tonumber(doc.downloadTotal)
		up_total = tonumber(doc.uploadTotal)
		conn_count = #(doc.connections or {})
		traffic_accum_tick(doc)
	end
	-- 负载：/proc/loadavg 前三数
	local load1, load5, load15 = nil, nil, nil
	local lf = io.open("/proc/loadavg", "r")
	if lf then
		local l = lf:read("*l")
		lf:close()
		if l then
			load1, load5, load15 = l:match("^(%S+)%s+(%S+)%s+(%S+)")
			load1 = tonumber(load1) load5 = tonumber(load5) load15 = tonumber(load15)
		end
	end
	return {
		running = true,
		down_total = down_total, up_total = up_total, conn_count = conn_count,
		mem_kb = singbox_mem_kb(pid), cpu_pct = singbox_cpu_pct(pid),
		load1 = load1, load5 = load5, load15 = load15,
		top_hosts = traffic_top_hosts(),
	}
end

-- 代理 IP 主源：ip-api.com 经 SOCKS，lang=zh-CN 取中文归属地（免费版只支持 http，不支持 https）
-- 失败等 1 秒重试一次（偶发抖动当场过去）；两次都失败回 nil，由调用方回落备用源
local function ip_proxy_via_ipapi(sys)
	local url = "http://ip-api.com/json/?lang=zh-CN&fields=status,country,regionName,city,isp,query"
	for attempt = 1, 2 do
		local body = sys.exec("curl -s --max-time 8 --socks5-hostname 127.0.0.1:1080 '" .. url .. "' 2>/dev/null") or ""
		local ok, doc = pcall(jsonc.parse, body)
		if ok and doc and doc.status == "success" and doc.query then
			local loc = doc.country or ""
			if doc.city and doc.city ~= "" and doc.city ~= doc.country then loc = loc .. " " .. doc.city end
			if doc.isp and doc.isp ~= "" then loc = loc .. " " .. doc.isp end
			loc = loc:gsub("^%s+", ""):gsub("%s+$", "")
			return {ip = doc.query, loc = loc}
		end
		if attempt == 1 then sys.call("sleep 1") end
	end
	return nil
end

-- 代理 IP 备用源：Cloudflare trace 经同一 SOCKS 出口（只取 ip= 与 loc= 两行，无 ISP 信息）
local CF_LOC_ZH = {HK = "香港", US = "美国", JP = "日本", SG = "新加坡", TW = "台湾", MO = "澳门", KR = "韩国"}
local function ip_proxy_via_cftrace(sys)
	local body = sys.exec("curl -s --max-time 8 --socks5-hostname 127.0.0.1:1080 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null") or ""
	local ip = body:match("ip=([^\r\n]+)")
	if ip then ip = ip:gsub("%s+$", "") end
	if not ip or ip == "" or (not ip:find(".", 1, true) and not ip:find(":", 1, true)) then return nil end
	local code = body:match("loc=(%u+)")
	local loc = (code and CF_LOC_ZH[code]) or code or ""
	if loc ~= "" then loc = loc .. "（备用源）" else loc = "备用源" end
	return {ip = ip, loc = loc}
end

-- IP 地址：直连 IP（myip.ipip.net，国内服务，走直连）与代理 IP（ip-api 经 SOCKS，走代理出口）
-- 缓存按直连/代理分开记新鲜度（各自带 ts；旧缓存只有顶层 ts 时用顶层 ts 兜底）。
-- 失败不污染成功值：查不到时保留上一次的好值并标 stale=true（页面显示“（上次）”）；
-- 全部查不到才记 proxy_fail_ts，30 秒内不再重查。force=true 时跳过缓存与失败节流、实时重查。
local function ip_info(force)
	local cached = read_json(IP_CACHE)
	local now = os.time()
	local function part_ts(part)
		if part and part.ts then return part.ts end
		if cached and cached.ts then return cached.ts end
		return nil
	end
	local d_old = cached and cached.direct or nil
	local p_old = cached and cached.proxy or nil
	local d_ts, p_ts = part_ts(d_old), part_ts(p_old)
	local d_fresh = (not force) and d_old and d_old.ip and d_ts and (now - d_ts) < IP_CACHE_TTL
	local p_fresh = (not force) and p_old and p_old.ip and p_ts and (now - p_ts) < IP_CACHE_TTL
	if d_fresh and p_fresh then return cached end
	local sys = require("luci.sys")
	local out = {ts = now}
	-- 直连：只在不新鲜时重查；失败保留旧值（标 stale）
	if d_fresh then
		out.direct = {ip = d_old.ip, loc = d_old.loc or "", ts = d_ts}
	else
		local direct = (sys.exec("curl -s --max-time 8 https://myip.ipip.net 2>/dev/null") or ""):gsub("%s+$", "")
		local dip, dloc = direct:match("当前 IP：([%d%.]+)%s+来自于：(.+)")
		if dip then
			out.direct = {ip = dip, loc = (dloc or ""):gsub("%s+$", ""), ts = now}
		elseif d_old and d_old.ip then
			out.direct = {ip = d_old.ip, loc = d_old.loc or "", ts = d_ts, stale = true}
		end
	end
	-- 代理：只在不新鲜时重查；失败重试一次→回落 Cloudflare trace→仍失败保留旧值（标 stale）
	if p_fresh then
		out.proxy = {ip = p_old.ip, loc = p_old.loc or "", ts = p_ts}
	else
		local p_fail_ts = cached and cached.proxy_fail_ts or nil
		local throttled = (not force) and p_fail_ts and (now - p_fail_ts) < IP_FAIL_TTL
		if throttled then
			out.proxy_fail_ts = p_fail_ts
			if p_old and p_old.ip then
				out.proxy = {ip = p_old.ip, loc = p_old.loc or "", ts = p_ts, stale = true}
			end
		else
			local got = ip_proxy_via_ipapi(sys) or ip_proxy_via_cftrace(sys)
			if got then
				got.ts = now
				out.proxy = got
			else
				if p_old and p_old.ip then
					out.proxy = {ip = p_old.ip, loc = p_old.loc or "", ts = p_ts, stale = true}
				end
				out.proxy_fail_ts = now
			end
		end
	end
	write_file(IP_CACHE, jsonc.stringify(out))
	return out
end

-- ---------- 订阅 ----------
local function get_subs()
	local doc = read_json(SUBSFILE)
	if not doc or not doc.subscriptions then return {} end
	return doc.subscriptions
end

-- 订阅流量/到期：解析 Subscription-Userinfo 响应头
-- （upload=X; download=Y; total=Z; expire=T，expire 为空表示长期有效）
local function parse_userinfo_header(hdr)
	if not hdr or hdr == "" then return nil end
	local line = hdr:match("[Ss][Uu][Bb][Ss][Cc][Rr][Ii][Pp][Tt][Ii][Oo][Nn]%-[Uu][Ss][Ee][Rr][Ii][Nn][Ff][Oo]:%s*([^\r\n]+)")
	if not line then return nil end
	local function num(key)
		local v = line:match(key .. "%s*=%s*(%d+)")
		return v and tonumber(v) or nil
	end
	local total = num("total")
	if not total or total <= 0 then return nil end
	return {
		upload = num("upload") or 0,
		download = num("download") or 0,
		total = total,
		expire = num("expire"),
		updated_at = os.time(),
	}
end

local function get_userinfo()
	local doc = read_json(USERINFOFILE)
	if type(doc) ~= "table" then return {} end
	return doc
end

-- 字节数自动换算（B/KB/MB/GB/TB，1 位小数）
local function fmt_bytes(n)
	n = tonumber(n) or 0
	if n >= 1099511627776 then return string.format("%.1f TB", n / 1099511627776) end
	if n >= 1073741824 then return string.format("%.1f GB", n / 1073741824) end
	if n >= 1048576 then return string.format("%.1f MB", n / 1048576) end
	if n >= 1024 then return string.format("%.1f KB", n / 1024) end
	return tostring(math.floor(n)) .. " B"
end

-- 订阅流量展示（供订阅表渲染）：每订阅一条 {pct, cls, text}
-- 进度条按“剩余%”画（与 Clash 面板同款）：绿>20%／黄5–20%／红<5%或用完
local function userinfo_display()
	local ui = get_userinfo()
	local out = {}
	for tag, v in pairs(ui) do
		if type(v) == "table" and v.total and v.total > 0 then
			local used = (v.upload or 0) + (v.download or 0)
			local rem = v.total - used
			if rem < 0 then rem = 0 end
			local pct = math.floor(rem / v.total * 1000 + 0.5) / 10
			local cls = pct > 20 and "sb-ui-ok" or (pct >= 5 and "sb-ui-mid" or "sb-ui-bad")
			local text = "剩余 " .. fmt_bytes(rem) .. " / " .. fmt_bytes(v.total) .. "（" .. string.format("%.1f", pct) .. "%）"
			if v.expire and v.expire > 0 then
				local days = math.floor((v.expire - os.time()) / 86400)
				if days < 0 then days = 0 end
				text = text .. " • 到期 " .. os.date("%Y-%m-%d", v.expire) .. "（剩余 " .. tostring(days) .. " 天）"
			else
				text = text .. " • 长期有效"
			end
			out[tag] = { pct = pct, cls = cls, text = text }
		end
	end
	return out
end

-- ---------- 规则 ----------
-- 保护规则：102 排除（第 1 条，不可删、不可移）、VM 排除、Tailscale 排除
local function is_protected_rule(rule)
	if not rule then return false end
	if rule.source_ip_cidr and rule.source_ip_cidr[1] == "192.168.2.4/32" then return true end
	if rule.source_ip_cidr and rule.source_ip_cidr[1] == "192.168.2.100/32" then return true end
	if rule.domain_suffix and #rule.domain_suffix == 1 and rule.domain_suffix[1] == "tailscale.com" then return true end
	return false
end

-- ---------- 手动锁定节点（selector，不重启切换） ----------
-- 锁定原理：配置里加一个 selector 出站 "manual"（含全部订阅节点），
-- 把走代理的规则（AI→us、GitHub→us、搜狗→hk、国外→other、final→other）
-- 的出口改指 manual；直连规则（102、私网、geosite-cn、geoip-cn、苹果/微软等）
-- 一律不动，顺序也不动。切换节点只调 clash_api（PUT /proxies/manual），不重启。
-- 恢复：按备份文件把规则与 final 指回原出口，重启一次。
-- 选方案 (b) 的原因：直连规则（geosite-cn/geoip-cn 等）与分组规则（AI/GitHub/搜狗）
-- 在规则表里是交错的，单条插入式锁定规则无法同时“在全部直连规则之后、在全部分组
-- 规则之前”，重排会打破搜狗→hk 先于 geosite-cn→direct 的既有优先级；改出口
-- 是改动最小、最不破坏现有分流的做法。

local function manual_read_state()
	local doc = read_json(MANUAL_STATE)
	if type(doc) ~= "table" then return nil end
	return doc
end

local function manual_write_state(doc)
	return write_file(MANUAL_STATE, jsonc.stringify(doc, true))
end

-- 删除锁文件（恢复自动后调用）。全局函数：不占 action() 的 upvalue。
function manual_remove_state()
	os.remove(MANUAL_STATE)
end

-- 清理 dnsmasq 缓存：SIGHUP 让 dnsmasq 清缓存并重读配置，不中断服务、不重启。
-- 注意：清的是路由器本地 DNS（dnsmasq）缓存；sing-box 内部 DNS 缓存无 API 可清，要清只能重启 sing-box。
-- 全局函数：不占 action() 的 upvalue。返回 true 表示 dnsmasq 清后仍在运行。
function clear_dnsmasq_cache()
	local sys = require("luci.sys")
	sys.call("killall -HUP dnsmasq 2>/dev/null")
	sys.call("sleep 1")
	return sys.call("pgrep -f 'usr/sbin/dnsmasq' >/dev/null 2>&1") == 0
end

-- ---------- 自定义组（分流规则页） ----------
-- 组定义存状态文件，规则同步进 config.json（sing-box 规则不接受未知字段，组名不能写进规则）。
-- 全局函数：不占 action() 的 upvalue（action() 已 59/60）。

-- 读自定义组定义；文件不存在或损坏时返回空组
function read_custom_groups()
	local doc = read_json(CUSTOM_GROUPS_FILE)
	if not doc or type(doc.groups) ~= "table" then return { groups = {} } end
	return doc
end

function write_custom_groups(doc)
	return write_file(CUSTOM_GROUPS_FILE, jsonc.stringify(doc, true))
end

-- 域名格式校验（ai_domain 与自定义组共用）
function valid_domain(d)
	return d:match("^[a-z0-9][a-z0-9%.%-]*[a-z0-9]$") and d:find(".", 1, true) and true or false
end

-- 两组域名是否同一集合（顺序无关）
function same_domain_set(a, b)
	if #a ~= #b then return false end
	local set = {}
	for _, d in ipairs(a) do set[d] = true end
	for _, d in ipairs(b) do if not set[d] then return false end end
	return true
end

-- 某条规则是否某自定义组的规则（域名集合＋出口都对上）
function custom_group_rule_matches(rule, group)
	return rule.domain_suffix and rule.outbound == group.outbound and same_domain_set(rule.domain_suffix, group.domains)
end

-- 从规则表里去掉所有自定义组规则（视图用：组规则只在自定义组卡片里管，不在表里重复显示）
function filter_custom_group_rules(rules, groups)
	if not groups or #groups == 0 then return rules end
	local out = {}
	for _, r in ipairs(rules) do
		local is_cg = false
		for _, g in ipairs(groups) do
			if custom_group_rule_matches(r, g) then is_cg = true break end
		end
		if not is_cg then out[#out + 1] = r end
	end
	return out
end

-- 深拷贝组列表（同步前留旧快照用，防原地修改互相污染）
function copy_groups(groups)
	local out = {}
	for _, g in ipairs(groups or {}) do
		local domains = {}
		for _, d in ipairs(g.domains or {}) do domains[#domains + 1] = d end
		out[#out + 1] = { name = g.name, outbound = g.outbound, domains = domains }
	end
	return out
end

-- 找 AI 规则下标（domain_suffix 含 openai.com）
function find_ai_rule_index(cfg)
	if not cfg or not cfg.route or not cfg.route.rules then return nil end
	for i, r in ipairs(cfg.route.rules) do
		if r.domain_suffix then
			for _, d in ipairs(r.domain_suffix) do
				if d == "openai.com" then return i end
			end
		end
	end
	return nil
end

-- 自定义组规则插入位置：AI 规则之后；无 AI 规则时插到保护规则之后；都没有时插到最前
function find_custom_group_insert_pos(cfg)
	local ai = find_ai_rule_index(cfg)
	if ai then return ai end
	local rules = (cfg and cfg.route and cfg.route.rules) or {}
	local last_protect = 0
	for i, r in ipairs(rules) do
		if r.source_ip_cidr then
			for _, c in ipairs(r.source_ip_cidr) do
				if c == "192.168.2.4/32" or c == "192.168.2.100/32" then last_protect = i end
			end
		end
		if r.domain_suffix and #r.domain_suffix == 1 and r.domain_suffix[1] == "tailscale.com" then
			last_protect = i
		end
	end
	return last_protect
end

-- 同步自定义组进配置：先删旧组规则，再把新组规则插到 AI 规则之后（空域名组不插规则）
function sync_custom_groups(cfg, old_groups, new_groups)
	if not cfg.route then cfg.route = {} end
	if not cfg.route.rules then cfg.route.rules = {} end
	local rules = cfg.route.rules
	for i = #rules, 1, -1 do
		for _, g in ipairs(old_groups or {}) do
			if custom_group_rule_matches(rules[i], g) then
				table.remove(rules, i)
				break
			end
		end
	end
	local pos = find_custom_group_insert_pos(cfg)
	local n = 0
	for _, g in ipairs(new_groups or {}) do
		if g.domains and #g.domains > 0 then
			n = n + 1
			local rule = { domain_suffix = g.domains, outbound = g.outbound }
			table.insert(rules, pos + n, rule)
		end
	end
	return true
end

-- 某域名已在哪个组里（自定义组返回组名，AI 组返回 "AI"，都不在返回 nil）
function domain_owner(domain, groups, cfg)
	for _, g in ipairs(groups or {}) do
		for _, d in ipairs(g.domains or {}) do
			if d == domain then return g.name end
		end
	end
	if cfg and cfg.route and cfg.route.rules then
		for _, r in ipairs(cfg.route.rules) do
			if r.domain_suffix then
				local is_ai = false
				for _, d in ipairs(r.domain_suffix) do
					if d == "openai.com" then is_ai = true break end
				end
				if is_ai then
					for _, dd in ipairs(r.domain_suffix) do
						if dd == domain then return "AI" end
					end
				end
			end
		end
	end
	return nil
end

-- 自定义组改动落盘：同步规则＋校验保存＋写状态文件＋重启。返回 ok, errmsg
function custom_groups_apply(cfg, old_groups, doc)
	sync_custom_groups(cfg, old_groups, doc.groups)
	local ok, err = save_config_checked(cfg)
	if not ok then return false, err end
	write_custom_groups(doc)
	restart_preserve_autostart()
	return true, nil
end

-- 锁定态判定（兼容新旧两种结构；定义见文件前部的 local manual_is_locked 前向声明）：
-- 已迁移到开关结构：锁定 = 三个开关的 default 均为 manual（重启后仍有效）；
-- 未迁移（旧结构）：外国规则指 manual。
function manual_is_locked(cfg)
	if not cfg then return false end
	if route_switches_present(cfg) then
		return route_switches_default_locked(cfg)
	end
	local idx = foreign_rule_index(cfg)
	if not idx then return false end
	return (cfg.route.rules[idx].outbound or "") == MANUAL_TAG
end

-- 找到走代理的规则（AI/GitHub/搜狗/gstatic/国外），返回 {key={idx=, outbound=}}
local function manual_proxy_rules(cfg)
	local found = {}
	if not cfg or not cfg.route or not cfg.route.rules then return found end
	for i, r in ipairs(cfg.route.rules) do
		local key = nil
		if r.domain_suffix then
			for _, d in ipairs(r.domain_suffix) do
				if d == "openai.com" then key = "ai" end
				if d == "github.com" then key = "github" end
				if d == "sogou.com" then key = "sogou" end
				if d == "gstatic.com" then key = "gstatic" end
			end
		end
		if r.rule_set == "geosite-geolocation-!cn" then key = "foreign" end
		if key then found[key] = { idx = i, outbound = r.outbound or "" } end
	end
	return found
end

-- manual 选择器的应有成员：配置里全部 vless/trojan/anytls/hysteria2 出站 tag（排序）＋ "warp-masque"。
-- 全局函数（不加 local）：action() 的 upvalue 已满 60，全局查找不占 upvalue（同 merge_recommendations）。
function manual_member_tags(cfg)
	local tags = {}
	for _, ob in ipairs(cfg.outbounds or {}) do
		if ob.type == "vless" or ob.type == "trojan" or ob.type == "anytls" or ob.type == "hysteria2" then
			tags[#tags + 1] = ob.tag
		end
	end
	table.sort(tags)
	tags[#tags + 1] = "warp-masque"
	return tags
end

-- 节点是否在 manual 选择器的应有成员里（订阅刷新后改名/删节点即不在）。
-- 全局函数（同上，不占 action() 的 upvalue）。
function manual_has_node(cfg, node)
	for _, t in ipairs(manual_member_tags(cfg)) do
		if t == node then return true end
	end
	return false
end

-- 确保 manual selector 存在（含全部订阅节点 + warp-masque 可选项）；缺失时新建
local function manual_ensure_selector(cfg, default_node)
	local tags = manual_member_tags(cfg)
	local sel = nil
	for _, ob in ipairs(cfg.outbounds or {}) do
		if ob.tag == MANUAL_TAG and ob.type == "selector" then sel = ob break end
	end
	if not sel then
		-- default_node 不在成员列表时不采纳（取 tags[1]，不把不存在的 tag 写进 default）
		local def = default_node
		if not def or def == "" or not manual_has_node(cfg, def) then def = tags[1] end
		sel = { type = "selector", tag = MANUAL_TAG, outbounds = tags, default = def }
		cfg.outbounds[#cfg.outbounds + 1] = sel
	else
		sel.outbounds = tags
		-- default_node 不在成员列表时不采纳：沿用原 default（须也在成员里），否则取 tags[1]
		if default_node and default_node ~= "" and manual_has_node(cfg, default_node) then
			sel.default = default_node
		elseif not manual_has_node(cfg, sel.default) then
			sel.default = tags[1]
		end
	end
	return sel
end

-- 应用锁定：首次锁定先备份原出口，改规则 + final 指 manual，保存并校验
local function manual_apply_lock(cfg, default_node)
	local proxy = manual_proxy_rules(cfg)
	local orig = manual_read_state()
	if not orig then
		orig = {
			ai = (proxy.ai and proxy.ai.outbound) or "us",
			github = (proxy.github and proxy.github.outbound) or "us",
			sogou = (proxy.sogou and proxy.sogou.outbound) or "hk",
			foreign = (proxy.foreign and proxy.foreign.outbound) or "other",
			gstatic = (proxy.gstatic and proxy.gstatic.outbound) or "scheme",
			final = (cfg.route and cfg.route.final) or "other",
		}
		manual_write_state(orig)
	elseif not orig.gstatic and proxy.gstatic then
		-- 旧锁文件（gstatic 丢失前建的 5 键版）无 gstatic 项时按当前出口补记；
		-- 当前出口若已是 manual（锁定态），记 "scheme"（gstatic 未锁定时本就指 scheme）。
		local cur = proxy.gstatic.outbound or ""
		orig.gstatic = (cur ~= "" and cur ~= MANUAL_TAG) and cur or "scheme"
		manual_write_state(orig)
	end
	manual_ensure_selector(cfg, default_node)
	-- 上锁期间 A/B 切换被禁用；把当前方案记进 scheme 选择器的 default，
	-- 解锁重启后 scheme 从 default 恢复，即回到上锁前所在的方案。
	-- （clash_api 读不到时按配置文件推断：default 不行则按当前国外规则出口）
	local scheme_now = clash_scheme_now() or scheme_default(cfg)
	if not scheme_now then
		local fo = (proxy.foreign and proxy.foreign.outbound) or ""
		if fo == "other" then scheme_now = "other"
		elseif fo == "warp-masque" then scheme_now = "warp-masque" end
	end
	scheme_ensure_selector(cfg, scheme_now)
	if proxy.ai then cfg.route.rules[proxy.ai.idx].outbound = MANUAL_TAG end
	if proxy.github then cfg.route.rules[proxy.github.idx].outbound = MANUAL_TAG end
	if proxy.sogou then cfg.route.rules[proxy.sogou.idx].outbound = MANUAL_TAG end
	if proxy.foreign then cfg.route.rules[proxy.foreign.idx].outbound = MANUAL_TAG end
	if proxy.gstatic then cfg.route.rules[proxy.gstatic.idx].outbound = MANUAL_TAG end
	if cfg.route then cfg.route.final = MANUAL_TAG end
	return save_config_checked(cfg)
end

-- 恢复自动：按备份把出口指回原值，删备份
local function manual_restore(cfg)
	local orig = manual_read_state() or { ai = "us", github = "us", sogou = "hk", foreign = "other", final = "other" }
	local proxy = manual_proxy_rules(cfg)
	if proxy.ai then cfg.route.rules[proxy.ai.idx].outbound = orig.ai end
	if proxy.github then cfg.route.rules[proxy.github.idx].outbound = orig.github end
	if proxy.sogou then cfg.route.rules[proxy.sogou.idx].outbound = orig.sogou end
	if proxy.foreign then cfg.route.rules[proxy.foreign.idx].outbound = orig.foreign end
	if proxy.gstatic then cfg.route.rules[proxy.gstatic.idx].outbound = orig.gstatic or "scheme" end
	if cfg.route then cfg.route.final = orig.final end
	local ok, err = save_config_checked(cfg)
	if ok then os.remove(MANUAL_STATE) end
	return ok, err
end

-- clash_api：读 manual 当前选中节点（复用本请求已抓的 /proxies 文档）
local function clash_manual_now()
	local doc = clash_proxies_doc()
	if not doc then return nil end
	local p = doc.proxies[MANUAL_TAG]
	if not p then return nil end
	return p.now or nil
end

-- clash_api：读 manual 当前选中节点 + 订阅 + 延迟（供状态栏“当前模式”行与 traffic 刷新）
-- 延迟优先取该节点自身的 urltest 延迟（与节点表同源），取不到时回落到 manual 选择器自身的 history
local function clash_manual_info()
	local doc = clash_proxies_doc()
	if not doc then return nil end
	local p = doc.proxies[MANUAL_TAG]
	if not p or not p.now then return nil end
	local now = p.now
	local delay = nil
	if p.history and p.history[1] and p.history[1].delay then delay = p.history[1].delay end
	local latmap = clash_latency() or {}
	if latmap[now] then delay = latmap[now] end
	return { now = now, sub = node_sub_map()[now] or "", delay = delay }
end

-- clash_api：把 manual 切换到指定节点（不重启），成功返回 true
local function clash_set_manual(node)
	local sys = require("luci.sys")
	local esc = node:gsub("\\", "\\\\"):gsub('"', '\\"')
	local body = '{"name":"' .. esc .. '"}'
	local tmp = "/tmp/sb-manual-set.json"
	if not write_file(tmp, body) then return false, "写临时文件失败" end
	local code = sys.exec("curl -s --max-time 5 -X PUT -H 'Content-Type: application/json' --data-binary @" .. tmp .. " -o /dev/null -w '%{http_code}' http://" .. CLASH_API .. "/proxies/" .. MANUAL_TAG .. " 2>/dev/null") or ""
	os.remove(tmp)
	code = code:gsub("%s+$", "")
	if code ~= "204" and code ~= "200" then
		return false, "clash_api 返回 HTTP " .. (code ~= "" and code or "无响应")
	end
	clash_proxies_invalidate()  -- PUT 后缓存失效（含 /proxies 文件缓存），读回 now 时重新抓
	local now = clash_manual_now()
	if now ~= node then
		return false, "切换未生效（当前仍为 " .. (now or "未知") .. "）"
	end
	return true, nil
end


-- ---------- 开关选择器（切回自动不重启） ----------
-- 结构：ai/github 规则→route-us，sogou 规则→route-hk，
-- foreign/gstatic 规则与 route.final→route-scheme；
-- 每个开关是 2 成员 selector {manual, <自动目标>}。
-- 锁定＝3 次 Clash API PUT 把开关拨到 manual；恢复＝拨回各自自动目标，
-- 全程不改配置、不重启。开关的 config 内 default 跟随锁定态
-- （锁定=manual、解锁=自动目标），只保存不重启，重启后仍回到锁定/自动态；
-- 订阅刷新原样保留 selector（rebuild_outbounds 按类型保留，selector 不在排除之列）。
-- 全部是全局函数：action() 的 upvalue 已满 60，全局查找不占 upvalue
-- （同 manual_member_tags / merge_recommendations 的写法）。

-- 开关定义：tag 与自动目标（锁定时的目标固定为 manual）
local ROUTE_SWITCHES = {
	{ tag = "route-us", auto = "us" },
	{ tag = "route-hk", auto = "hk" },
	{ tag = "route-scheme", auto = "scheme" },
}

-- 找配置里的一个开关选择器（按 tag）
function route_switch_find(cfg, tag)
	if not cfg or not cfg.outbounds then return nil end
	for _, ob in ipairs(cfg.outbounds) do
		if ob.tag == tag and ob.type == "selector" then return ob end
	end
	return nil
end

-- 配置是否已迁移到开关结构（外国规则与 final 均指 route-scheme，且 3 个开关都在）
function route_switches_present(cfg)
	if not cfg or not cfg.route then return false end
	local proxy = manual_proxy_rules(cfg)
	if not proxy.foreign or proxy.foreign.outbound ~= "route-scheme" then return false end
	if (cfg.route.final or "") ~= "route-scheme" then return false end
	for _, sw in ipairs(ROUTE_SWITCHES) do
		if not route_switch_find(cfg, sw.tag) then return false end
	end
	return true
end

-- 开关的 default 是否全部为 manual（即锁定态；重启后仍有效）
function route_switches_default_locked(cfg)
	for _, sw in ipairs(ROUTE_SWITCHES) do
		local sel = route_switch_find(cfg, sw.tag)
		if not sel or sel.default ~= "manual" then return false end
	end
	return true
end

-- 运行态：3 个开关的当前选中是否全部为 manual（Clash API 读不到时返回 nil）
function route_switches_runtime_locked()
	local doc = clash_proxies_doc()
	if not doc or not doc.proxies then return nil end
	for _, sw in ipairs(ROUTE_SWITCHES) do
		local p = doc.proxies[sw.tag]
		if not p or p.now ~= "manual" then return false end
	end
	return true
end

-- 确保 3 个开关选择器存在（成员固定 {manual, 自动目标}），并按锁定态同步 default；
-- 缺失时新建。只改内存里的 cfg 表，不保存（调用方保存）。
function route_switches_ensure(cfg, locked)
	for _, sw in ipairs(ROUTE_SWITCHES) do
		local sel = route_switch_find(cfg, sw.tag)
		local def = locked and "manual" or sw.auto
		if not sel then
			sel = { type = "selector", tag = sw.tag, outbounds = { "manual", sw.auto }, default = def }
			cfg.outbounds[#cfg.outbounds + 1] = sel
		else
			sel.outbounds = { "manual", sw.auto }
			sel.default = def
		end
	end
end

-- 一次性装机迁移：把规则与 final 改指开关（ai/github→route-us、sogou→route-hk、
-- foreign/gstatic→route-scheme、final→route-scheme），开关 default 跟随当前锁定态；
-- 已锁定且有锁文件时，把锁文件里的 orig 改写为开关 tag（恢复时指回开关，不破坏结构）。
-- 只改配置并保存，不重启（调用方重启一次生效）。已迁移时直接返回 true。
function route_switch_migrate(cfg)
	if route_switches_present(cfg) then return true, nil end
	local proxy = manual_proxy_rules(cfg)
	local locked = manual_is_locked(cfg)
	local state = manual_read_state()
	if locked and state then
		state.ai = "route-us"
		state.github = "route-us"
		state.sogou = "route-hk"
		state.foreign = "route-scheme"
		state.gstatic = "route-scheme"
		state.final = "route-scheme"
		manual_write_state(state)
	end
	if proxy.ai then cfg.route.rules[proxy.ai.idx].outbound = "route-us" end
	if proxy.github then cfg.route.rules[proxy.github.idx].outbound = "route-us" end
	if proxy.sogou then cfg.route.rules[proxy.sogou.idx].outbound = "route-hk" end
	if proxy.foreign then cfg.route.rules[proxy.foreign.idx].outbound = "route-scheme" end
	if proxy.gstatic then cfg.route.rules[proxy.gstatic.idx].outbound = "route-scheme" end
	if cfg.route then cfg.route.final = "route-scheme" end
	route_switches_ensure(cfg, locked)
	return save_config_checked(cfg)
end

-- Clash API：读一个 selector 当前选中（复用本请求已抓的 /proxies 文档）
function clash_proxy_now(tag)
	local doc = clash_proxies_doc()
	if not doc then return nil end
	local p = doc.proxies[tag]
	if not p then return nil end
	return p.now or nil
end

-- Clash API：把一个 selector 切到指定出口（不重启），读回核对；
-- PUT 或读回失败都重试一次（共 2 次），仍失败返回 false。
function clash_set_proxy(tag, target)
	local sys = require("luci.sys")
	local esc = target:gsub("\\", "\\\\"):gsub('"', '\\"')
	local body = '{"name":"' .. esc .. '"}'
	local tmp = "/tmp/sb-proxy-set.json"
	if not write_file(tmp, body) then return false, "写临时文件失败" end
	local last_err = nil
	for _ = 1, 2 do
		local code = sys.exec("curl -s --max-time 5 -X PUT -H 'Content-Type: application/json' --data-binary @" .. tmp .. " -o /dev/null -w '%{http_code}' http://" .. CLASH_API .. "/proxies/" .. tag .. " 2>/dev/null") or ""
		code = code:gsub("%s+$", "")
		if code == "204" or code == "200" then
			clash_proxies_invalidate()  -- PUT 后缓存失效（含 /proxies 文件缓存），读回 now 时重新抓
			local now = clash_proxy_now(tag)
			if now == target then
				os.remove(tmp)
				return true, nil
			end
			last_err = "切换未生效（当前仍为 " .. (now or "未知") .. "）"
		else
			last_err = "clash_api 返回 HTTP " .. (code ~= "" and code or "无响应")
		end
	end
	os.remove(tmp)
	return false, last_err
end

-- 把 3 个开关拨到目标态（locked=true 拨 manual，false 拨各自自动目标）；
-- 先读当前选中，只拨不在目标态的；逐个读回核对，失败重试一次；
-- 返回 ok, err（err 含失败的开关名；已成功的开关保持已拨态，重试可补齐，
-- 防半截状态靠报错可见＋重试收敛）。
function route_switches_set(locked)
	local failed = {}
	for _, sw in ipairs(ROUTE_SWITCHES) do
		local target = locked and "manual" or sw.auto
		local now = clash_proxy_now(sw.tag)
		if now ~= target then
			local ok, err = clash_set_proxy(sw.tag, target)
			if not ok then failed[#failed + 1] = sw.tag .. "（" .. (err or "切换失败") .. "）" end
		end
	end
	if #failed > 0 then
		return false, "开关切换失败：" .. table.concat(failed, "、")
	end
	return true, nil
end

-- 锁定时的配置同步（只保存不重启）：开关 default 置 manual、manual 选择器
-- default 置锁定节点、锁文件记 orig 为开关 tag 并记 node 为锁定节点
-- （回落逻辑靠锁文件里的 node 找被删的节点）。
-- 返回 ok, err。
function route_switches_lock_config(cfg, node)
	route_switches_ensure(cfg, true)
	manual_ensure_selector(cfg, node)
	local orig = manual_read_state()
	if not orig then
		orig = {
			ai = "route-us", github = "route-us", sogou = "route-hk",
			foreign = "route-scheme", gstatic = "route-scheme", final = "route-scheme",
		}
	end
	orig.node = node
	manual_write_state(orig)
	return save_config_checked(cfg)
end

-- 恢复时的配置同步（只保存不重启）：开关 default 拨回各自自动目标。
-- 返回 ok, err。
function route_switches_unlock_config(cfg)
	route_switches_ensure(cfg, false)
	return save_config_checked(cfg)
end


-- ---------- 节点延迟历史（功能 1） ----------
-- 实测结论（2026-11-29）：sing-box 的 /proxies history 每代理只保留最新 1 条，
-- 且只在延迟变化时才更新（HK 06 的 58ms 从 04:00 重启后 6.5 小时未变，
-- 10:48 才变为 62ms）。所以快照按 API 自带时间去重：时间没变就不记，
-- 只记真正变化的点；稳定节点历史天然是平的，这是实情不是 bug。
-- 曾有成功记录、现在无延迟的节点记一个空点（疑似失联），连续空点只记一个。
-- 换节点历史：7 个 urltest 组的 now 变化时记一行（时间 + 旧 → 新）；
-- 首次只记基线（last_now），不算一次切换。
-- 取数搭在已有刷新上（page 渲染与 traffic 轮询复用本次已抓的 /proxies 文档，
-- 不另发请求）；文件封顶：每节点 10 条、每组换节点 10 条、文件超 150KB 时每 tag 留 5 条。
local LAT_HIST_MAX = 10
local function latency_history_snapshot(doc)
	if not doc or not doc.proxies then return false end
	local hist = read_json(LAT_HIST_FILE)
	if type(hist) ~= "table" then hist = {} end
	hist.tags = type(hist.tags) == "table" and hist.tags or {}
	hist.switches = type(hist.switches) == "table" and hist.switches or {}
	hist.last_now = type(hist.last_now) == "table" and hist.last_now or {}
	local changed = false
	for tag, p in pairs(doc.proxies) do
		local h = p.history
		if h and h[1] and h[1].delay and h[1].time then
			local t = tostring(h[1].time):match("^(%d+%-%d+%-%d+T%d+:%d+:%d+)") or tostring(h[1].time)
			local list = hist.tags[tag]
			if type(list) ~= "table" then list = {} hist.tags[tag] = list end
			local last = list[#list]
			if not last or last.t ~= t then
				list[#list + 1] = { t = t, d = h[1].delay }
				while #list > LAT_HIST_MAX do table.remove(list, 1) end
				changed = true
			end
		else
			local list = hist.tags[tag]
			if type(list) == "table" and #list > 0 then
				local last = list[#list]
				if last and last.d ~= nil then
					list[#list + 1] = { t = os.date("!%Y-%m-%dT%H:%M:%SZ") }
					while #list > LAT_HIST_MAX do table.remove(list, 1) end
					changed = true
				end
			end
		end
	end
	for _, g in ipairs({ "us", "hk", "jp", "tw", "sg", "other", "apro" }) do
		-- 协议子组：地区组 now 可能指向子组 tag，用 resolve_group_now 解析为真实节点
		-- 再记切换，否则历史里记的是子组切换。
		local now = resolve_group_now(doc, g)
		if now and now ~= "" then
			local prev = hist.last_now[g]
			if prev and prev ~= now then
				local sw = hist.switches[g]
				if type(sw) ~= "table" then sw = {} hist.switches[g] = sw end
				sw[#sw + 1] = { t = os.time(), from = prev, to = now }
				while #sw > LAT_HIST_MAX do table.remove(sw, 1) end
				changed = true
			end
			hist.last_now[g] = now
			if prev ~= now then changed = true end  -- 基线首次写入也落盘
		end
	end
	if not changed then return false end
	local s = jsonc.stringify(hist)
	if #s > 153600 then
		for _, list in pairs(hist.tags) do while #list > 5 do table.remove(list, 1) end end
		s = jsonc.stringify(hist)
	end
	return write_file(LAT_HIST_FILE, s)
end

-- 前向声明：page()（在下）在定义之前调用 get_manual_nodes_list，local 须先声明才可见
local get_manual_nodes_list

function index()
	entry({"admin", "services", "sing-box"}, call("page"), _("sing-box"), 60).dependent = false
	entry({"admin", "services", "sing-box", "action"}, call("action"), nil).dependent = true
end

function page()
	clash_cache_reset()  -- 本请求内 /proxies 与 /connections 只抓一次
	-- O1：首屏渲染不再同步等 Clash API（/proxies 最长 5 秒阻塞）：get_state(true)
	-- 跳过 current_scheme() 的 live API 读（只按配置 default 推断方案），
	-- 节点延迟 / ping 兜底 / 锁定节点 / 状态摘要 / 延迟历史快照一律不随首屏算，
	-- 改由 traffic AJAX 回填（视图先画“测速中…”；摘要与锁定行 traffic 已会刷新；
	-- 延迟历史快照改由 traffic 轮询做，首屏不再做）。
	local st = get_state(true)
	st.nodes = get_nodes()
	st.subs = get_subs()
	st.sub_ui = userinfo_display()
	st.manual_nodes = get_manual_nodes_list()
	local cfg = req_config()
	st.rules = (cfg and cfg.route and cfg.route.rules) or {}
	st.custom_groups = (read_custom_groups() or {}).groups or {}
	st.rules = filter_custom_group_rules(st.rules, st.custom_groups)
	st.clash_lat = nil
	st.ping_lat = {}
	st.manual_now = nil
	st.manual_sub = ""
	st.manual_delay = nil
	luci.template.render("sing-box/sing-box", st)
end

-- ---------- VLESS 解析与分组（订阅刷新用） ----------
local REGION_KEYWORDS = {
	us = {"美国", "🇺🇸", "US", "USA", "美西", "美东", "洛杉矶", "纽约", "旧金山", "西雅图", "芝加哥", "硅谷"},
	hk = {"香港", "🇭🇰", "HK", "Hong Kong"},
	jp = {"日本", "🇯🇵", "JP", "Japan", "东京", "大阪"},
	tw = {"台湾", "🇹🇼", "TW", "Taiwan", "台北"},
	sg = {"新加坡", "🇸🇬", "SG", "Singapore"},
}
local GROUP_LABEL = {us = "美国", hk = "香港", jp = "日本", tw = "台湾", sg = "新加坡", other = "其他", apro = "apro"}
local EXCLUDE_WORDS = {"永久官网", "剩余流量", "套餐到期"}

local function group_of(name)
	for _, w in ipairs(EXCLUDE_WORDS) do
		if name:find(w, 1, true) then return nil end
	end
	for _, g in ipairs({"us", "hk", "jp", "tw", "sg"}) do
		for _, kw in ipairs(REGION_KEYWORDS[g]) do
			if name:find(kw, 1, true) then return g end
		end
	end
	return "other"
end

-- 解析一条 vless:// 链接；失败返回 nil
local function parse_vless(link)
	local uuid, server, port, query, name = link:match("^vless://([^@]+)@([^:]+):(%d+)%??([^#]*)#?(.*)$")
	if not uuid or not server or not port then return nil end
	name = urldecode(name or "")
	if name == "" then name = server .. ":" .. port end
	local params = {}
	for kv in (query or ""):gmatch("([^&]+)") do
		local k, v = kv:match("^([^=]+)=(.*)$")
		if k then params[k] = urldecode(v or "") end
	end
	local ob = {
		type = "vless", tag = name, server = server,
		server_port = tonumber(port), uuid = uuid,
	}
	if params.flow and params.flow ~= "" then ob.flow = params.flow end
	local sec = params.security or ""
	local sni = params.sni or params.servername or ""
	local fp = params.fingerprint or "chrome"
	if sec == "reality" then
		ob.tls = {
			enabled = true, server_name = sni,
			utls = {enabled = true, fingerprint = fp},
			reality = {
				enabled = true,
				public_key = params.pbk or "",
				short_id = params.sid or "",
			},
		}
	elseif sec == "tls" then
		ob.tls = {
			enabled = true, server_name = sni,
			utls = {enabled = true, fingerprint = fp},
		}
	end
	local t = params.type or "tcp"
	if t == "ws" then
		ob.transport = {
			type = "ws", path = params.path or "/",
			headers = {Host = params.host or server},
		}
	elseif t == "grpc" then
		ob.transport = {type = "grpc", service_name = params.serviceName or ""}
	end
	return ob
end

-- 解析一条 trojan:// 链接；失败返回 nil
local function parse_trojan(link)
	local password, server, port, query, name = link:match("^trojan://([^@]+)@([^:]+):(%d+)%??([^#]*)#?(.*)$")
	if not password or not server or not port then return nil end
	name = urldecode(name or "")
	if name == "" then name = server .. ":" .. port end
	local params = {}
	for kv in (query or ""):gmatch("([^&]+)") do
		local k, v = kv:match("^([^=]+)=(.*)$")
		if k then params[k] = urldecode(v or "") end
	end
	local ob = {
		type = "trojan", tag = name, server = server,
		server_port = tonumber(port), password = urldecode(password),
	}
	local sni = params.sni or params.peer or ""
	local fp = params.fp or params.fingerprint or "chrome"
	local tls = {
		enabled = true, server_name = sni,
		utls = {enabled = true, fingerprint = fp},
	}
	if params.allowInsecure == "1" or params.allowInsecure == "true" then tls.insecure = true end
	ob.tls = tls
	local t = params.type or "tcp"
	if t == "ws" then
		ob.transport = {
			type = "ws", path = params.path or "/",
			headers = {Host = params.host or server},
		}
	elseif t == "grpc" then
		ob.transport = {type = "grpc", service_name = params.serviceName or ""}
	end
	return ob
end

-- 解析一条 anytls:// 链接；失败返回 nil（anytls 协议本身走 TLS，无 transport）
local function parse_anytls(link)
	local password, server, port, query, name = link:match("^anytls://([^@]+)@([^:]+):(%d+)%??([^#]*)#?(.*)$")
	if not password or not server or not port then return nil end
	name = urldecode(name or "")
	if name == "" then name = server .. ":" .. port end
	local params = {}
	for kv in (query or ""):gmatch("([^&]+)") do
		local k, v = kv:match("^([^=]+)=(.*)$")
		if k then params[k] = urldecode(v or "") end
	end
	local ob = {
		type = "anytls", tag = name, server = server,
		server_port = tonumber(port), password = urldecode(password),
	}
	local sni = params.sni or params.peer or ""
	local tls = {enabled = true, server_name = sni}
	if params.insecure == "1" or params.insecure == "true" then tls.insecure = true end
	ob.tls = tls
	return ob
end

-- 解析一条 hysteria2:// 链接；失败返回 nil
-- （hysteria2 走 TLS，无 transport；sing-box 1.14 的 hysteria2 出站无 version 字段，
--  也无 pinSHA256 字段——链接里 insecure=1 时跳过证书校验，pin 校验本就多余，故不带入配置；
--  fastopen 参数无对应字段，忽略。上下行限速取 downmbps/upmbps。）
local function parse_hysteria2(link)
	local password, server, port, query, name = link:match("^hysteria2://([^@]+)@([^:]+):(%d+)%??([^#]*)#?(.*)$")
	if not password or not server or not port then return nil end
	name = urldecode(name or "")
	if name == "" then name = server .. ":" .. port end
	local params = {}
	for kv in (query or ""):gmatch("([^&]+)") do
		local k, v = kv:match("^([^=]+)=(.*)$")
		if k then params[k] = urldecode(v or "") end
	end
	local ob = {
		type = "hysteria2", tag = name, server = server,
		server_port = tonumber(port), password = urldecode(password),
	}
	local down = tonumber(params.downmbps or "")
	local up = tonumber(params.upmbps or "")
	if down and down > 0 then ob.down_mbps = down end
	if up and up > 0 then ob.up_mbps = up end
	local sni = params.sni or params.peer or ""
	local tls = {enabled = true, server_name = sni}
	if params.insecure == "1" or params.insecure == "true" then tls.insecure = true end
	ob.tls = tls
	return ob
end

-- 从订阅文本（base64 或明文）解析出 outbound 列表
local function parse_subscription_text(text)
	local nodes = {}
	-- 若整段是 base64，先解码
	local decoded = text
	if not (text:find("vless://", 1, true) or text:find("trojan://", 1, true) or text:find("anytls://", 1, true) or text:find("hysteria2://", 1, true)) then
		local sys = require("luci.sys")
		local tmp = "/tmp/sb-sub-decode.txt"
		-- 订阅 base64 常为几万字节的单行：本机 openssl base64 -d 的行缓冲装不下长单行，
		-- 整段解出 0 字节（64 字符短串可解、全量 59616 字节不可解，实测）。
		-- 先去空白、按 64 字符折行、补结尾换行再解。
		local b64 = text:gsub("%s+", "")
		local parts = {}
		for i = 1, #b64, 64 do parts[#parts + 1] = b64:sub(i, i + 63) end
		write_file(tmp, table.concat(parts, "\n") .. "\n")
		-- 主路由无 base64 小程序，优先用 openssl 解码（实测 base64 -d 不存在致解码为空）
		if sys.call("command -v openssl >/dev/null 2>&1") == 0 then
			sys.call("openssl base64 -d -in " .. tmp .. " > " .. tmp .. ".out 2>/dev/null")
		else
			sys.call("base64 -d " .. tmp .. " > " .. tmp .. ".out 2>/dev/null")
		end
		decoded = read_file(tmp .. ".out") or ""
		os.remove(tmp)
		os.remove(tmp .. ".out")
	end
	for line in (decoded or ""):gmatch("[^\r\n]+") do
		line = line:gsub("^%s+", ""):gsub("%s+$", "")
		local ob = nil
		if line:sub(1, 8) == "vless://" then
			ob = parse_vless(line)
		elseif line:sub(1, 9) == "trojan://" then
			ob = parse_trojan(line)
		elseif line:sub(1, 9) == "anytls://" then
			ob = parse_anytls(line)
		elseif line:sub(1, 12) == "hysteria2://" then
			ob = parse_hysteria2(line)
		end
		if ob then nodes[#nodes + 1] = ob end
	end
	return nodes
end

-- ---------- 手动添加节点 ----------
-- 手动节点存独立文件（一行一条原始链接），订阅刷新时合并进来，不会被清掉。
-- 解析一条手动链接（只收 vless/trojan/anytls/hysteria2），失败返回 nil
local function parse_manual_link(link)
	if link:sub(1, 8) == "vless://" then return parse_vless(link)
	elseif link:sub(1, 9) == "trojan://" then return parse_trojan(link)
	elseif link:sub(1, 9) == "anytls://" then return parse_anytls(link)
	elseif link:sub(1, 12) == "hysteria2://" then return parse_hysteria2(link)
	end
	return nil
end

-- 读手动节点文件，返回原始链接行（去空白、去空行）
local function get_manual_links()
	local text = read_file(MANUAL_NODES_FILE) or ""
	local links = {}
	for line in (text .. "\n"):gmatch("([^\r\n]*)\n") do
		line = line:gsub("^%s+", ""):gsub("%s+$", "")
		if line ~= "" then links[#links + 1] = line end
	end
	return links
end

-- 手动节点解析成 outbound 列表（_sub 标“手动”，供重建与展示用）
local function get_manual_nodes_parsed()
	local out = {}
	for _, link in ipairs(get_manual_links()) do
		local ob = parse_manual_link(link)
		if ob then ob._sub = "手动" out[#out + 1] = ob end
	end
	return out
end

-- 供订阅页展示：{tag, server, port, link}（按文件顺序；link 为原始链接，供编辑表单回填）
function get_manual_nodes_list()
	local list = {}
	for _, link in ipairs(get_manual_links()) do
		local ob = parse_manual_link(link)
		if ob then list[#list + 1] = {tag = ob.tag, server = ob.server, port = ob.server_port, link = link} end
	end
	return list
end

-- 前向声明：rebuild_with_manual 在下文定义之前调用 rebuild_outbounds，local 须先声明才可见
local rebuild_outbounds

-- 用当前配置里的订阅节点 + 文件里的手动节点重建（node_add/node_del 用，不重新拉订阅）。
-- 配置里已有的手动节点（nodes.json 里 sub=“手动”）跳过，改从文件重加，避免重复。
local function rebuild_with_manual()
	local submap = node_sub_map()
	local cfg = req_config()
	local all_nodes = {}
	if cfg and cfg.outbounds then
		for _, ob in ipairs(cfg.outbounds) do
			if (ob.type == "vless" or ob.type == "trojan" or ob.type == "anytls" or ob.type == "hysteria2") and ob.tag then
				local stag = submap[ob.tag]
				if not stag then
					for _, s in ipairs(get_subs()) do
						if ob.tag:sub(1, #s.tag + 1) == s.tag .. "-" then stag = s.tag end
					end
				end
				if stag and stag ~= "手动" then
					local copy = {}
					for k, v in pairs(ob) do copy[k] = v end
					copy._sub = stag
					all_nodes[#all_nodes + 1] = copy
				end
			end
		end
	end
	for _, ob in ipairs(get_manual_nodes_parsed()) do
		all_nodes[#all_nodes + 1] = ob
	end
	return rebuild_outbounds(all_nodes)
end

-- 订阅更新后同步 manual 成员：始终重建 manual 选择器的成员列表
-- （新节点进、已删节点出，否则 dangling 引用会让 sing-box check 失败）；
-- 锁定的节点被订阅移除时回落（同地区节点优先，否则 warp-masque）。
-- 注意：锁文件在这里不写，由调用方在配置保存成功后写（保存失败时不写，
-- 锁文件与配置不脱节）。
-- 返回回落信息（无回落时 nil）：{ removed = 旧节点, fallback = 新节点 }。
-- 全局函数（同 manual_member_tags，不占 action() 的 upvalue）。
function manual_sync_members(cfg)
	-- 始终重建成员列表，保持当前 default（仍在成员里才保留，否则取首个节点）
	local sel = nil
	for _, ob in ipairs(cfg.outbounds or {}) do
		if ob.tag == MANUAL_TAG and ob.type == "selector" then sel = ob break end
	end
	manual_ensure_selector(cfg, sel and sel.default or nil)
	local state = manual_read_state()
	if not state then return nil end
	local node = (state.node or ""):gsub("^%s*(.-)%s*$", "%1")
	if node == "" then return nil end
	if manual_has_node(cfg, node) then return nil end
	local fb = manual_fallback_node(cfg, node) or "warp-masque"
	manual_ensure_selector(cfg, fb)
	return { removed = node, fallback = fb }
end

-- 找回落节点：与被删节点同地区（group_of）的节点优先，否则返回 nil
-- （调用方改用 warp-masque）。全局函数（同上）。
function manual_fallback_node(cfg, removed)
	local tags = manual_member_tags(cfg)
	if #tags == 0 then return nil end
	local g = group_of(removed)
	if g then
		for _, t in ipairs(tags) do
			if group_of(t) == g then return t end
		end
	end
	return nil
end


-- 用新节点集重建 outbounds（vless/trojan/anytls/hysteria2 + 7 个 urltest 组）并写回 config；
-- apro 订阅的节点只进 apro 组，不进地区组（现有地区组与流量走向保持原样）；
-- 保留 warp-masque / direct / block 与 route.rules / dns / inbounds 原样。
-- 返回 true/false, errmsg, 统计, 回落信息
-- （锁定的节点被订阅移除时为 {removed = 旧节点, fallback = 新节点}，否则 nil）。
-- all_nodes 里的 outbound 可带 _sub（订阅名，仅用于 nodes.json，写配置前剥离）。
function rebuild_outbounds(all_nodes)
	local cfg = req_config()
	if not cfg then return false, "读取现有配置失败。", nil end
	local groups = {us = {}, hk = {}, jp = {}, tw = {}, sg = {}, other = {}, apro = {}}
	local kept = {}
	for _, ob in ipairs(all_nodes) do
		-- apro 订阅的节点只进 apro 组，不进地区组
		local g = (ob._sub == "apro") and "apro" or group_of(ob.tag)
		if g then
			groups[g][#groups[g] + 1] = ob.tag
			kept[#kept + 1] = ob
		end
	end
	-- 去重 tag（同名节点加后缀）
	local seen = {}
	for _, ob in ipairs(kept) do
		local base = ob.tag
		local n = 1
		while seen[ob.tag] do
			n = n + 1
			ob.tag = base .. "-" .. n
		end
		seen[ob.tag] = true
	end
	-- 重新按去重后的 tag 建分组
	groups = {us = {}, hk = {}, jp = {}, tw = {}, sg = {}, other = {}, apro = {}}
	for _, ob in ipairs(kept) do
		local g = (ob._sub == "apro") and "apro" or group_of(ob.tag)
		if g then groups[g][#groups[g] + 1] = ob.tag end
	end
	local new_out = {}
	for _, ob in ipairs(kept) do
		local clean = {}
		for k, v in pairs(ob) do
			if k ~= "_sub" then clean[k] = v end
		end
		new_out[#new_out + 1] = clean
	end
	-- 协议子组（GFW P0/P1，2026-11-30）：每个地区组按节点协议拆成子 urltest 组
	-- （如 hk-vless），地区组本身改为 urltest over [子组 tags… + warp-masque]；
	-- 只当某协议在该地区 >=1 节点时建子组（免流500G 订阅丢失后 hysteria2 组为空，不建）。
	-- 嵌套 urltest 由 sing-box 支持（urltest 成员可为 urltest）；save_config_checked
	-- 会跑 sing-box check，不合法时拒绝保存、保旧配置。
	-- 未知类型节点（tag_type 查不到时，不应发生）直接挂地区组，不静默丢弃。
	local tag_type = {}
	for _, ob in ipairs(kept) do tag_type[ob.tag] = ob.type end
	local PROTO_ORDER = { "vless", "trojan", "anytls", "hysteria2" }
	for _, g in ipairs({"us", "hk", "jp", "tw", "sg", "other", "apro"}) do
		-- 6 个地区组永远建组（0 节点时只剩 warp-masque 兜底）：删掉唯一提供某地区
		-- 节点的订阅也不会让该组被 dropped，sing-box check 不会拦下；
		-- apro 组无规则指它，空了仍 dropped（不建组）。
		if #groups[g] > 0 or g ~= "apro" then
			local members = {}
			local direct = {}
			for _, proto in ipairs(PROTO_ORDER) do
				local sub_members = {}
				for _, t in ipairs(groups[g]) do
					if tag_type[t] == proto then sub_members[#sub_members + 1] = t end
				end
				if #sub_members > 0 then
					local subtag = g .. "-" .. proto
					new_out[#new_out + 1] = {
						type = "urltest", tag = subtag,
						outbounds = sub_members,
						url = "http://cp.cloudflare.com/generate_204",
						interval = "3m", tolerance = 50,
					}
					members[#members + 1] = subtag
				end
			end
			for _, t in ipairs(groups[g]) do
				if not tag_type[t] then direct[#direct + 1] = t end
			end
			for _, t in ipairs(direct) do members[#members + 1] = t end
			if g ~= "apro" then members[#members + 1] = "warp-masque" end
			new_out[#new_out + 1] = {
				type = "urltest", tag = g,
				outbounds = members,
				url = "http://cp.cloudflare.com/generate_204",
				interval = "3m", tolerance = 50,
			}
		end
	end
	-- 保留非节点 / 非 urltest 的原有出站（warp-masque / direct / block）；
	-- 节点出站（vless/trojan/anytls/hysteria2）一律由订阅重建，不保留旧的（否则新旧同名节点会重复）
	local old = cfg.outbounds or {}
	for _, ob in ipairs(old) do
		if ob.type ~= "vless" and ob.type ~= "trojan" and ob.type ~= "anytls" and ob.type ~= "hysteria2" and ob.type ~= "urltest" then
			new_out[#new_out + 1] = ob
		end
	end
	cfg.outbounds = new_out
	-- 订阅刷新后同步 manual 成员：锁定的节点被订阅移除时回落
	-- （同地区节点优先，否则 warp-masque），回落信息作第 4 个返回值带出。
	local fb_info = manual_sync_members(cfg)
	local ok, err = save_config_checked(cfg)
	if not ok then return false, err, nil end
	-- 配置保存成功后，再把回落写进锁文件（保存失败时不写，锁文件与配置不脱节）
	if fb_info then
		local st = manual_read_state()
		if st then st.node = fb_info.fallback; manual_write_state(st) end
	end
	-- 更新 nodes.json（与沙箱 gen-config.py 同结构，供节点页用，不含凭证）
	local sub_count = {}
	for _, ob in ipairs(kept) do
		local s = ob._sub or ""
		sub_count[s] = (sub_count[s] or 0) + 1
	end
	local subs_list = {}
	for s, c in pairs(sub_count) do
		if s ~= "" then subs_list[#subs_list + 1] = {tag = s, node_count = c} end
	end
	table.sort(subs_list, function(a, b) return a.tag < b.tag end)
	local groups_list = {}
	for _, g in ipairs({"us", "hk", "jp", "tw", "sg", "other", "apro"}) do
		if #groups[g] > 0 then
			groups_list[#groups_list + 1] = {tag = g, name = GROUP_LABEL[g], node_count = #groups[g]}
		end
	end
	local nodes_list = {}
	for _, ob in ipairs(kept) do
		local g = (ob._sub == "apro") and "apro" or group_of(ob.tag)
		local sec = ""
		if ob.tls and ob.tls.reality then sec = "reality"
		elseif ob.tls then sec = "tls" end
		nodes_list[#nodes_list + 1] = {
			tag = ob.tag, name = ob.tag, sub = ob._sub or "",
			region = g, region_name = GROUP_LABEL[g] or "其他",
			group = g, server = ob.server, port = ob.server_port,
			security = sec, transport = (ob.transport and ob.transport.type) or "tcp",
		}
	end
	local nodes_doc = {
		generated_at = os.date("%Y-%m-%d %H:%M"),
		subscriptions = subs_list,
		groups = groups_list,
		nodes = nodes_list,
	}
	write_file(NODESFILE, jsonc.stringify(nodes_doc, true))
	-- O3：nodes.json 已换盘，清掉当次请求内的节点缓存再渲染
	drop_req_nodes()
	local stats = {total = #kept}
	for _, g in ipairs({"us", "hk", "jp", "tw", "sg", "other", "apro"}) do stats[g] = #groups[g] end
	return true, nil, stats, fb_info
end

-- 拉取全部订阅并重建节点（手动刷新与 cron 自动更新共用）。
-- 返回 ok, errmsg, stats, failed, zero, preserved, fb_info：
-- failed 为拉取失败的订阅名，zero 为拉取成功但解析出 0 个节点的订阅名，
-- preserved 为失败/0节点订阅保留的旧节点数（tag -> 数量），
-- fb_info 为锁定的节点被订阅移除时的回落信息 {removed, fallback}（无回落时 nil）。
-- 失败/0节点的订阅保留其旧节点（订阅方临时故障不应清空节点，urltest 会自动跳过死节点）；
-- 全部失败或 0 节点时不改配置（保旧配置）。
function refresh_all_subscriptions()
	local sys = require("luci.sys")
	local subs = get_subs()
	if #subs == 0 then return false, "没有订阅可刷新。", nil, {}, {}, {} end
	-- 旧节点：按订阅归属（先查 nodes.json 的 tag->订阅映射，查不到再回落到名字前缀）
	local old_by_sub = {}
	local submap = node_sub_map()
	local old_cfg = req_config()
	if old_cfg and old_cfg.outbounds then
		for _, ob in ipairs(old_cfg.outbounds) do
			if (ob.type == "vless" or ob.type == "trojan" or ob.type == "anytls" or ob.type == "hysteria2") and ob.tag then
				local stag = submap[ob.tag]
				if not stag then
					for _, s in ipairs(subs) do
						if ob.tag:sub(1, #s.tag + 1) == s.tag .. "-" then stag = s.tag end
					end
				end
				if stag then
					old_by_sub[stag] = old_by_sub[stag] or {}
					local copy = {}
					for k, v in pairs(ob) do copy[k] = v end
					copy._sub = stag
					old_by_sub[stag][#old_by_sub[stag] + 1] = copy
				end
			end
		end
	end
	local all_nodes = {}
	local failed = {}
	local function keep_old(tag)
		local kept = old_by_sub[tag] or {}
		for _, ob in ipairs(kept) do all_nodes[#all_nodes + 1] = ob end
		return #kept
	end
	local per_sub = {}
	local preserved = {}
	local userinfo_new = {}
	for _, s in ipairs(subs) do
		local tmp = "/tmp/sb-sub-fetch.txt"
		local hdr = "/tmp/sb-sub-fetch.hdr"
		-- URL 用单引号包裹（内含单引号时转义），防 shell 元字符；
		-- 带 Clash UA（部分机场只给 Clash 客户端回 userinfo 响应头），-D 抓响应头取流量/到期
		local qurl = "'" .. s.url:gsub("'", "'\\''") .. "'"
		local rc = sys.call("curl -s --max-time 30" .. sub_ua_arg(s) .. " -D " .. hdr .. " -o " .. tmp .. " " .. qurl .. " 2>/dev/null")
		local text = read_file(tmp) or ""
		local hdr_text = read_file(hdr) or ""
		os.remove(tmp)
		os.remove(hdr)
		local ui = parse_userinfo_header(hdr_text)
		if ui then userinfo_new[s.tag] = ui end
		if rc ~= 0 or text == "" then
			failed[#failed + 1] = s.tag
			local n = keep_old(s.tag)
			if n > 0 then preserved[s.tag] = n end
		else
			local nodes = parse_subscription_text(text)
			if #nodes == 0 then
				-- Clash UA 拿到的是 Clash YAML / sing-box JSON 配置（无 vless:// 行，解析 0 节点）；
				-- 换 v2rayNG UA 重拉一次取 base64 节点列表（userinfo 头仍用首轮 Clash UA 的，已保留）。
				local tmp2 = "/tmp/sb-sub-fetch2.txt"
				local rc2 = sys.call("curl -s --max-time 30 -A 'v2rayNG' -o " .. tmp2 .. " " .. qurl .. " 2>/dev/null")
				local text2 = read_file(tmp2) or ""
				os.remove(tmp2)
				if rc2 == 0 and text2 ~= "" then
					local nodes2 = parse_subscription_text(text2)
					if #nodes2 > 0 then nodes = nodes2 end
				end
			end
			per_sub[s.tag] = #nodes
			if #nodes == 0 then
				local n = keep_old(s.tag)
				if n > 0 then preserved[s.tag] = n end
			else
				for _, ob in ipairs(nodes) do
					ob._sub = s.tag
					all_nodes[#all_nodes + 1] = ob
				end
			end
		end
	end
	if #all_nodes == 0 then
		local zero = {}
		for _, s in ipairs(subs) do
			if per_sub[s.tag] == 0 then zero[#zero + 1] = s.tag end
		end
		return false, "所有订阅拉取失败（" .. table.concat(failed, "、") .. "），配置未改动。", nil, failed, zero, preserved
	end
	-- 手动节点：订阅刷新时合并进来（订阅全挂时上面已返回，不会把订阅节点清掉）
	for _, ob in ipairs(get_manual_nodes_parsed()) do
		all_nodes[#all_nodes + 1] = ob
	end
	local ok, err, stats, fb_info = rebuild_outbounds(all_nodes)
	if not ok then return false, err, nil, failed, {}, preserved end
	-- 订阅流量/到期：只更新本次拉到响应头的订阅，失败的保留旧数据（不清空）
	local ui_old = get_userinfo()
	for tag, v in pairs(userinfo_new) do ui_old[tag] = v end
	write_file(USERINFOFILE, jsonc.stringify(ui_old, true))
	local zero = {}
	for _, s in ipairs(subs) do
		if per_sub[s.tag] == 0 then zero[#zero + 1] = s.tag end
	end
	return true, nil, stats, failed, zero, preserved, fb_info
end

-- ---------- 动作 ----------
-- 重启服务但保留开机自启设置：init 脚本的 start_service() 会在
-- sing-box.main.enabled=0 时直接返回 0 且不启动（restart 是先 stop 再
-- start，等于把服务停掉且不再起来）。所以重启前临时把 enabled 置 1，
-- 重启完再恢复原值；服务已在跑时改回 enabled 不影响当前进程。
-- （2026-11-22 实锤：用户关自启后切方案 A，restart 把服务停了且没起来，
-- 页面报“重启失败（init 脚本返回码 0）”——返回码 0 是 init 脚本“成功地
-- 什么都没做”。）
-- （2026-11-22 18:3x 再实锤：导入备份调本函数同样 rc=0 但服务没起来，
-- 用户只得手动点启动。根因：INIT restart 是停＋启连发，旧进程还没彻底
-- 退出、新进程就去抢 TUN/端口，起不来；且 init 返回码 0 不代表进程在跑。
-- 修法：改显式 stop→等旧进程死透→start，并轮询确认进程真的在跑，
-- 起不来补一次 start；返回值以进程是否在跑为准，不再信 init 返回码。）
local function restart_preserve_autostart()
	local sys = require("luci.sys")
	local enabled = (sys.exec("uci get sing-box.main.enabled 2>/dev/null") or ""):gsub("%s+$", "")
	-- 临时开自启（start_service 在 enabled=0 时直接 return 0 不启动）
	sys.call("uci set sing-box.main.enabled='1' && uci commit sing-box && " .. INIT .. " enable")
	-- 先停，等旧进程彻底退出（最多 5 秒），再启动
	-- （路由器 busybox 的 sleep 不支持小数，只能用整秒）
	sys.call(INIT .. " stop")
	for _ = 1, 5 do
		if not sb_running() then break end
		sys.call("sleep 1")
	end
	sys.call(INIT .. " start")
	-- 等新进程起来（最多 10 秒）；起不来补一次 start，再等 5 秒
	local ok = false
	for _ = 1, 10 do
		if sb_running() then ok = true break end
		sys.call("sleep 1")
	end
	if not ok then sys.call(INIT .. " start") end
	for _ = 1, 5 do
		if sb_running() then ok = true break end
		sys.call("sleep 1")
	end
	-- 恢复原自启值
	if enabled ~= "1" then
		sys.call("uci set sing-box.main.enabled='0'; uci commit sing-box; " .. INIT .. " disable")
	end
	clash_proxies_invalidate()  -- 服务重启过，本请求内再读 clash_api 时重新抓（含 /proxies 文件缓存）
	return ok and 0 or 1
end

-- ---------- 规则追踪诊断（功能 2） ----------
-- 三步：(a) DNS 经 dnsmasq(:53) -> sing-box dns-in(:5353) 解析；
-- (b) 按顺序走 config.json 规则表做静态匹配（domain_suffix/domain/
-- domain_keyword/domain_regex/ip_cidr/port/inbound 可判定；rule_set/
-- geosite/geoip 是二进制规则集（/etc/sing-box/*.srs），静态展不开，
-- 记为候选、由 (c) 实测裁决）；(c) 经 SOCKS 真实 curl 一次拿 HTTP 状态，
-- 再经 nixio 发 SOCKS CONNECT 建连保持、读 /connections 拿 sing-box
-- 实际命中的规则与出口链（ground truth）。
-- 追踪模拟从路由器本机经 SOCKS 发起的请求（入站 socks-in）；
-- 来源 IP 规则（102/VM 排除）针对局域网设备，不参与本次判定。
local function trace_parse_host(input)
	if not input then return nil end
	local s = tostring(input):gsub("^%s+", ""):gsub("%s+$", "")
	if s == "" then return nil end
	local curl_url = s
	if not curl_url:match("^https?://") then curl_url = "https://" .. s end
	s = s:gsub("^https?://", "")
	s = s:gsub("^[^/]*@", "")
	local hostport = s:match("^([^/%?#]+)")
	if not hostport or hostport == "" then return nil end
	local host = hostport:match("^([^%:]+)")
	local port = hostport:match("%:(%d+)$")
	if not host or host == "" then return nil end
	host = host:lower()
	if not host:match("^[a-z0-9%.%-]+$") then return nil end
	if not host:find(".", 1, true) then return nil end
	if #host > 253 then return nil end
	if host:match("^%d+%.%d+%.%d+%.%d+$") then return nil end  -- 纯 IP 不在本次追踪范围
	local pnum = tonumber(port)
	if not pnum then pnum = curl_url:match("^https://") and 443 or 80 end
	return host, curl_url, pnum
end

-- DNS：经 dnsmasq(:53) 查，dnsmasq 通用上游就是 sing-box dns-in(:5353)
local function trace_dns(host)
	local sys = require("luci.sys")
	local out = sys.exec("nslookup " .. host .. " 127.0.0.1 2>&1") or ""
	local ips = {}
	for ip in out:gmatch("Address:%s*(%d+%.%d+%.%d+%.%d+)") do
		if ip ~= "127.0.0.1" then ips[#ips + 1] = ip end
	end
	local seen, uniq = {}, {}
	for _, ip in ipairs(ips) do
		if not seen[ip] then seen[ip] = true uniq[#uniq + 1] = ip end
	end
	return uniq, out
end

local function trace_ip_to_num(ip)
	local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
	if not a then return nil end
	return ((tonumber(a) * 256 + tonumber(b)) * 256 + tonumber(c)) * 256 + tonumber(d)
end

local function trace_cidr_match(ip, cidr)
	local base, bits = cidr:match("^([^/]+)/(%d+)$")
	if not base then return ip == cidr end
	local n_ip, n_base = trace_ip_to_num(ip), trace_ip_to_num(base)
	if not n_ip or not n_base then return false end
	bits = tonumber(bits)
	if bits == 0 then return true end
	if bits == 32 then return n_ip == n_base end
	local div = 2 ^ (32 - bits)
	return math.floor(n_ip / div) == math.floor(n_base / div)
end

-- 静态匹配一条规则：true=命中，false=不命中，nil=无法判定
-- （规则内多个条件是 AND：任一可判定条件不命中即 false；有无法判定的
-- 条件且其余全命中即 nil；未知条件一律按无法判定处理）
local TRACE_KNOWN_KEYS = {
	domain_suffix = true, domain = true, domain_keyword = true, domain_regex = true,
	ip_cidr = true, source_ip_cidr = true, port = true,
	rule_set = true, geosite = true, geoip = true,
	protocol = true, network = true, inbound = true,
	outbound = true, action = true,
}
local function trace_rule_match(rule, ctx)
	if rule.action and not rule.outbound then return false end  -- sniff/hijack-dns 等动作规则不参与出口判定
	if rule.inbound and rule.inbound ~= "socks-in" then return false end
	local undecidable = false
	if rule.domain_suffix then
		local hit = false
		for _, suf in ipairs(rule.domain_suffix) do
			if ctx.host == suf or ctx.host:sub(-(#suf + 1)) == "." .. suf then hit = true break end
		end
		if not hit then return false end
	end
	if rule.domain then
		local hit = false
		for _, d in ipairs(rule.domain) do if ctx.host == d then hit = true break end end
		if not hit then return false end
	end
	if rule.domain_keyword then
		local hit = false
		for _, kw in ipairs(rule.domain_keyword) do if ctx.host:find(kw, 1, true) then hit = true break end end
		if not hit then return false end
	end
	if rule.domain_regex then
		local hit = false
		for _, pat in ipairs(rule.domain_regex) do
			local ok, m = pcall(string.match, ctx.host, pat)
			if ok and m then hit = true break end
		end
		if not hit then return false end
	end
	if rule.ip_cidr then
		local hit = false
		for _, ip in ipairs(ctx.ips) do
			for _, cidr in ipairs(rule.ip_cidr) do
				if trace_cidr_match(ip, cidr) then hit = true break end
			end
			if hit then break end
		end
		if not hit then return false end
	end
	if rule.source_ip_cidr then return false end  -- 来源 IP 规则不适用本次追踪
	if rule.port then
		local p = rule.port
		local hit = false
		if type(p) == "number" then hit = (p == ctx.port)
		elseif type(p) == "string" then
			local lo, hi = p:match("^(%d+)%-(%d+)$")
			if lo then hit = (ctx.port >= tonumber(lo) and ctx.port <= tonumber(hi))
			else hit = (tonumber(p) == ctx.port) end
		end
		if not hit then return false end
	end
	if rule.protocol then
		if rule.protocol ~= "tcp" then return false end  -- 本次是 TCP 请求
	end
	if rule.network then
		if rule.network ~= "tcp" then return false end
	end
	if rule.rule_set or rule.geosite or rule.geoip then undecidable = true end
	for k in pairs(rule) do
		if not TRACE_KNOWN_KEYS[k] then undecidable = true break end
	end
	if undecidable then return nil end
	return true
end

-- 规则一句话描述（供追踪结果展示；与分流规则页的匹配列同口径）
local function trace_rule_text(rule)
	if not rule then return "" end
	local function short_list(prefix, list, max_n)
		if not list or #list == 0 then return nil end
		if #list <= max_n then return prefix .. " " .. table.concat(list, ",") end
		local shown = {}
		for k = 1, max_n do shown[#shown + 1] = list[k] end
		return prefix .. " " .. table.concat(shown, ",") .. " 等 " .. #list .. " 个"
	end
	return short_list("来源", rule.source_ip_cidr, 3)
		or short_list("目标 IP", rule.ip_cidr, 3)
		or short_list("域名后缀", rule.domain_suffix, 3)
		or short_list("域名", rule.domain, 3)
		or short_list("域名关键词", rule.domain_keyword, 3)
		or short_list("域名正则", rule.domain_regex, 3)
		or (rule.port and ("端口 " .. tostring(rule.port)))
		or short_list("geosite", rule.geosite, 3)
		or short_list("geoip", rule.geoip, 3)
		or (rule.rule_set and ("规则集 " .. rule.rule_set))
		or (rule.action and ("动作 " .. rule.action))
		or (rule.inbound and ("入站 " .. tostring(rule.inbound)))
		or "(其他)"
end

-- 按顺序走规则表：返回首个静态命中的规则，及其之前无法判定的规则集候选；
-- 无静态命中则落到 route.final（before 里仍可能有候选）
local function trace_static_walk(cfg, ctx)
	local cands = {}
	for i, r in ipairs((cfg.route and cfg.route.rules) or {}) do
		local m = trace_rule_match(r, ctx)
		if m == true then
			return { idx = i, outbound = r.outbound or r.action or "", rule = r, before = cands }
		elseif m == nil then
			local tag = r.rule_set
				or (r.geosite and ("geosite:" .. table.concat(r.geosite, ",")))
				or (r.geoip and ("geoip:" .. table.concat(r.geoip, ",")))
				or "规则集"
			cands[#cands + 1] = { idx = i, tag = tag, outbound = r.outbound or "" }
		end
	end
	return { idx = nil, outbound = (cfg.route and cfg.route.final) or "", rule = nil, before = cands, final = true }
end

-- 实测路由：经 nixio 直连 SOCKS（127.0.0.1:1080）发 CONNECT 建连并保持，
-- 不发 TLS/HTTP——连接本身即由 sing-box 按规则选路，/connections 里直接有
-- 该域名的 rule 与出口链。比慢速 curl 可靠：小响应（如 Google 302 仅 372 字节）
-- 在 --limit-rate 1 下也会一次读完立即关闭，连接只活约 0.3 秒，sleep 1 再查
-- 必定错过（2026-11-29 实测三连 miss）；而 SOCKS 建连保持多久由我们定。
-- 超时用 setblocking(false) + nixio.poll 做（poll 的 fd 须传 socket 对象本身，
-- events 用 poll_flags("in"/"out")，实测为准）。
local function trace_ground_truth(host, port)
	local ok_nix, nixio = pcall(require, "nixio")
	if not ok_nix then return nil end
	local sock = nixio.socket("inet", "stream")
	if not sock then return nil end
	local function close() pcall(function() sock:close() end) end
	local function send_all(data)
		local sent = 0
		while sent < #data do
			local n, err = sock:send(data:sub(sent + 1))
			if not n then return false end
			sent = sent + n
		end
		return true
	end
	local function recv_exact(n, timeout_ms)
		local buf = ""
		local deadline = os.time() + math.ceil(timeout_ms / 1000) + 1
		while #buf < n do
			local fds = {{ fd = sock, events = nixio.poll_flags("in") }}
			local r = nixio.poll(fds, 500)
			if r and r > 0 then
				local chunk = sock:recv(n - #buf)
				if not chunk or #chunk == 0 then return nil end
				buf = buf .. chunk
			elseif os.time() > deadline then
				return nil
			end
		end
		return buf
	end
	local ok = sock:connect("127.0.0.1", 1080)  -- 本机回环，阻塞 connect 即时返回
	if not ok then close() return nil end
	sock:setblocking(false)
	if not send_all(string.char(0x05, 0x01, 0x00)) then close() return nil end
	local g = recv_exact(2, 3000)
	if not g or g:byte(1) ~= 0x05 or g:byte(2) ~= 0x00 then close() return nil end
	port = port or 443
	if not send_all(string.char(0x05, 0x01, 0x00, 0x03, #host) .. host .. string.char(math.floor(port / 256), port % 256)) then close() return nil end
	local r = recv_exact(2, 5000)
	if not r or r:byte(1) ~= 0x05 or r:byte(2) ~= 0x00 then close() return nil end
	-- 建连已成、保持住：给 sing-box 一点时间登记连接，再读 /connections
	local sys = require("luci.sys")
	sys.call("sleep 1")
	clash_cache_reset()  -- 再抓 /connections 时不读旧缓存
	local doc = clash_connections_doc()
	local best = nil
	if doc then
		for _, c in ipairs(doc.connections or {}) do
			local h = (c.metadata or {}).host or ""
			if h == host then
				if not best or (c.start or "") > (best.start or "") then best = c end
			end
		end
	end
	close()
	if not best then return nil end
	return { rule = best.rule or "", chains = best.chains or {} }
end

-- ---------- 订阅编辑与手动节点编辑 ----------
-- 订阅编辑（全局函数：action() upvalue 已满 58/60，全局查找不占 upvalue）。
-- old_tag: 原订阅名；new_tag/new_url: 新值（已去空白）；new_ua: 新 UA（nil=默认 Clash UA，""=不传 -A，其余为自定义）。
-- 改名级联三处（订阅文件 tag、nodes.json 的 sub＋汇总 tag、userinfo 的 key），只改名不刷新、不重启；
-- URL/UA 变了则走现有刷新路径重拉全部订阅，服务在运行时重启生效（与 04:00 cron 同款顺序）。
-- 返回 ok, message：成功时 message 为成功文案；失败时 message 为报错文案（文件未改动，或仅订阅文件已保存但刷新失败，文案如实说明）。
function sub_edit_apply(old_tag, new_tag, new_url, new_ua)
	local sys = require("luci.sys")
	new_tag = (new_tag or ""):gsub("^%s+", ""):gsub("%s+$", "")
	new_url = (new_url or ""):gsub("^%s+", ""):gsub("%s+$", "")
	local subs = get_subs()
	local sub = nil
	for _, s in ipairs(subs) do if s.tag == old_tag then sub = s end end
	if not sub then return false, "未找到订阅“" .. old_tag .. "”。" end
	if new_tag == "" then return false, "订阅名不能为空。" end
	if new_url == "" then return false, "订阅 URL 不能为空。" end
	if not new_url:match("^https?://") then return false, "订阅 URL 须以 http:// 或 https:// 开头。" end
	local tag_changed = (new_tag ~= old_tag)
	if tag_changed then
		for _, s in ipairs(subs) do
			if s.tag == new_tag then return false, "已存在同名订阅“" .. new_tag .. "”，未修改。" end
		end
	end
	local url_changed = (new_url ~= sub.url)
	local ua_changed = (new_ua ~= sub.ua)
	if not tag_changed and not url_changed and not ua_changed then
		return false, "没有改动。"
	end
	-- 1. 先更新 subscriptions.json（刷新与级联都以它为准）
	sub.tag = new_tag
	sub.url = new_url
	if ua_changed then sub.ua = new_ua end
	if not write_file(SUBSFILE, jsonc.stringify({subscriptions = subs}, true)) then
		return false, "写入订阅文件失败，未修改。"
	end
	sys.call("chmod 600 " .. SUBSFILE .. " 2>/dev/null")
	-- 2. 改名级联：nodes.json 的 sub 字段＋订阅汇总 tag；userinfo 的 key（节点名/tag 不动，是提供方原名）
	if tag_changed then
		local ndoc = req_nodes()
		if ndoc then
			if ndoc.nodes then
				for _, n in ipairs(ndoc.nodes) do
					if n.sub == old_tag then n.sub = new_tag end
				end
			end
			if ndoc.subscriptions then
				for _, sc in ipairs(ndoc.subscriptions) do
					if sc.tag == old_tag then sc.tag = new_tag end
				end
			end
			write_file(NODESFILE, jsonc.stringify(ndoc, true))
			-- O3：nodes.json 已换盘（改名级联），清掉当次请求内的节点缓存
			drop_req_nodes()
		end
		local ui = get_userinfo()
		if ui[old_tag] ~= nil then
			ui[new_tag] = ui[old_tag]
			ui[old_tag] = nil
			write_file(USERINFOFILE, jsonc.stringify(ui, true))
		end
	end
	-- 3. 只改名：不刷新、不重启，到此为止
	if not url_changed and not ua_changed then
		return true, "订阅已改名为“" .. new_tag .. "”（原“" .. old_tag .. "”），节点归属与流量显示已同步更新，未重启服务。"
	end
	-- 4. URL/UA 变了：走现有刷新路径重拉，服务在运行时重启生效
	local was_running = sb_running()
	local pid_before = sb_run_pid()
	local ok, err, stats, failed, zero, preserved, fb_info = refresh_all_subscriptions()
	if not ok then
		return false, "订阅已保存（新 URL/UA 已写入），但刷新失败（" .. (err or "未知错误") .. "），节点未更新；请检查 URL 后再点“刷新全部订阅”。"
	end
	local msg = "订阅“" .. new_tag .. "”已更新，刷新完成：共 " .. tostring(stats.total) .. " 个节点。"
	if failed and #failed > 0 then msg = msg .. "失败订阅：" .. table.concat(failed, "、") .. "（其节点未更新）。" end
	if zero and #zero > 0 then msg = msg .. "0 节点订阅：" .. table.concat(zero, "、") .. "（拉取成功但无节点）。" end
	if preserved then
		local pp = {}
		for tag, n in pairs(preserved) do pp[#pp + 1] = tag .. " " .. n .. " 个旧节点" end
		if #pp > 0 then msg = msg .. "已保留：" .. table.concat(pp, "、") .. "。" end
	end
	if fb_info and fb_info.removed then
		msg = msg .. "锁定的节点“" .. fb_info.removed .. "”已被订阅移除，已切到“" .. fb_info.fallback .. "”。"
	end
	if was_running then
		local rc = restart_preserve_autostart()
		local pid_after = sb_run_pid()
		if rc == 0 and pid_after then
			msg = msg .. "服务已重启生效（进程号 " .. tostring(pid_before) .. " → " .. tostring(pid_after) .. "）。"
		else
			msg = msg .. "服务重启失败，请手动点“启动”检查。"
		end
	else
		msg = msg .. "服务未运行，下次启动时生效。"
	end
	return true, msg
end

-- 手动节点编辑（全局函数：同上，不占 action() upvalue）。
-- old_link: 原始链接（表单隐藏字段，精确定位行）；new_link: 新链接（已去空白）。
-- 校验与 node_add 同款（只收 vless/trojan/anytls/hysteria2）；保存后走 rebuild_with_manual 重建。
-- 返回 ok, message。
function manual_node_edit_apply(old_link, new_link)
	local sys = require("luci.sys")
	local links = get_manual_links()
	local idx = nil
	for i, link in ipairs(links) do
		if link == old_link then idx = i break end
	end
	if not idx then return false, "未找到该手动节点（原始链接已不在文件里）。" end
	if new_link == "" then return false, "节点链接不能为空。" end
	local ob = parse_manual_link(new_link)
	if not ob then
		return false, "新链接格式不支持，只收 vless://、trojan://、anytls://、hysteria2://。"
	end
	if new_link == old_link then return false, "没有改动。" end
	for i, link in ipairs(links) do
		if i ~= idx and link == new_link then
			return false, "新链接已存在，重复跳过。"
		end
	end
	links[idx] = new_link
	if not write_file(MANUAL_NODES_FILE, table.concat(links, "\n") .. (#links > 0 and "\n" or "")) then
		return false, "写入手动节点文件失败。"
	end
	sys.call("chmod 600 " .. MANUAL_NODES_FILE .. " 2>/dev/null")
	local ok, err, _, fb_info = rebuild_with_manual()
	if not ok then
		return false, "节点链接已写入文件，但重建配置失败（" .. (err or "未知错误") .. "），配置未改动。"
	end
	local msg = "手动节点已更新为“" .. ob.tag .. "”，配置已校验通过并保存；服务正在运行时请点“重启”生效。"
	if fb_info and fb_info.removed then
		msg = msg .. "锁定的节点“" .. fb_info.removed .. "”已被订阅移除，已切到“" .. fb_info.fallback .. "”。"
	end
	return true, msg, ob.tag
end

function action()
	clash_cache_reset()  -- 本请求内 /proxies 与 /connections 只抓一次
	local http = require("luci.http")
	local sys = require("luci.sys")
	-- 备份导入：只在 multipart 文件上传时才注册文件处理器；
	-- 普通表单（URL-encoded）不注册，避免干扰 formvalue 解析
	local upload_data = ""
	local upload_err = nil
	local ct = http.getenv("CONTENT_TYPE") or ""
	if ct:find("multipart/form-data", 1, true) then
		http.setfilehandler(function(meta, chunk, eof)
			if upload_err then return end
			if not chunk then return end
			upload_data = upload_data .. chunk
			if #upload_data > 1048576 then
				upload_err = "备份文件过大（超过 1 MiB），未导入。"
			end
		end)
	end
	local act = http.formvalue("action") or ""
	-- O3：latency / traffic 是纯读 AJAX，用不到 st，跳过完整 get_state()
	-- （约 10 次 shell 外调 + 配置解析 + 整份配置文本读取）
	local st
	if act ~= "latency" and act ~= "traffic" then
		st = get_state()
	end

	if act == "start" then
		local rc = sys.call("uci set sing-box.main.enabled='1' && uci commit sing-box && " .. INIT .. " enable && " .. INIT .. " start")
		sys.call("sleep 3")
		st = get_state()
		if st.running then st.message = "sing-box 已启动。"
		else st.errmsg = "启动失败（init 脚本返回码 " .. tostring(rc) .. "），请看下方状态，或用 SSH 看日志。" end
	elseif act == "stop" then
		sys.call(INIT .. " stop; uci set sing-box.main.enabled='0'; uci commit sing-box; " .. INIT .. " disable")
		sys.call("sleep 3")
		st = get_state()
		if not st.running then st.message = "sing-box 已停止（开机自启已关闭）。"
		else st.errmsg = "停止失败，进程仍在，请用 SSH 检查。" end
	elseif act == "restart" then
		-- 重启只应用当前配置，不改开机自启设置（用保留自启的重启）
		local rc = restart_preserve_autostart()
		sys.call("sleep 3")
		st = get_state()
		if st.running then st.message = "sing-box 已重启。"
		else st.errmsg = "重启失败（init 脚本返回码 " .. tostring(rc) .. "），请看下方状态，或用 SSH 看日志。" end
	elseif act == "clear_dns" then
		-- 清理 dnsmasq 缓存（AJAX，不整页刷新；sing-box 内部缓存无 API 可清，不在此处理）
		local ok = clear_dnsmasq_cache()
		http.prepare_content("application/json")
		http.write_json({ ok = ok, msg = ok and "DNS 缓存已清理。" or "清理失败，dnsmasq 未在运行。" })
		return
	elseif act == "ai_domain" then
		-- AI 组域名增删（AJAX）：改 AI 规则的 domain_suffix，保存并重启 sing-box 生效
		local op = http.formvalue("op") or ""
		local domain = (http.formvalue("domain") or ""):gsub("^%s+", ""):gsub("%s+$", ""):lower()
		local res = { ok = false, msg = "" }
		if domain == "" then
			res.msg = "域名不能为空。"
		elseif not domain:match("^[a-z0-9][a-z0-9%.%-]*[a-z0-9]$") or not domain:find(".", 1, true) then
			res.msg = "域名格式不正确（如 example.com）。"
		else
			local cfg = req_config()
			if not cfg or not cfg.route or not cfg.route.rules then
				res.msg = "读取配置失败。"
			else
				local ai_rule = nil
				for _, r in ipairs(cfg.route.rules) do
					if r.domain_suffix and r.outbound == "route-us" then
						for _, d in ipairs(r.domain_suffix) do
							if d == "openai.com" then ai_rule = r break end
						end
						if ai_rule then break end
					end
				end
				if not ai_rule then
					res.msg = "未找到 AI 规则。"
				else
					local list = ai_rule.domain_suffix
					if op == "add" then
						local exists = false
						for _, d in ipairs(list) do if d == domain then exists = true break end end
						if exists then
							res.msg = domain .. " 已在 AI 组里。"
						else
							list[#list + 1] = domain
							local ok, err = save_config_checked(cfg)
							if ok then
								restart_preserve_autostart()
								res.ok = true
								res.msg = "已添加 " .. domain .. " 并重启，AI 组已生效。"
							else
								res.msg = "保存失败：" .. (err or "")
							end
						end
					elseif op == "del" then
						local found = false
						for i = #list, 1, -1 do
							if list[i] == domain then table.remove(list, i) found = true end
						end
						if not found then
							res.msg = domain .. " 不在 AI 组里。"
						else
							local ok, err = save_config_checked(cfg)
							if ok then
								restart_preserve_autostart()
								res.ok = true
								res.msg = "已删除 " .. domain .. " 并重启。"
							else
								res.msg = "保存失败：" .. (err or "")
							end
						end
					else
						res.msg = "未知操作。"
					end
				end
			end
		end
		http.prepare_content("application/json")
		http.write_json(res)
		return
	elseif act == "custom_group_create" then
		-- 新建自定义组（AJAX）：组名＋出口＋域名（逗号分隔），同步规则＋保存＋重启
		local name = (http.formvalue("name") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local outbound = http.formvalue("outbound") or ""
		local domains_raw = (http.formvalue("domains") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local res = { ok = false, msg = "" }
		if name == "" then
			res.msg = "组名不能为空。"
		elseif name:match("[\"'\\]") or #name > 20 then
			res.msg = "组名不能含引号或反斜杠，且不超过 20 字。"
		elseif outbound == "" then
			res.msg = "请选择出口。"
		else
			local doc = read_custom_groups()
			for _, g in ipairs(doc.groups) do
				if g.name == name then res.msg = "组名已存在。" break end
			end
			if res.msg == "" then
				local domains = {}
				for d in domains_raw:gmatch("[^,%s]+") do
					d = d:lower()
					if not valid_domain(d) then res.msg = "域名格式不正确：" .. d break end
					domains[#domains + 1] = d
				end
				if res.msg == "" and #domains == 0 then res.msg = "至少填一个域名。" end
				if res.msg == "" then
					local seen = {}
					local uniq = {}
					for _, d in ipairs(domains) do
						if not seen[d] then seen[d] = true uniq[#uniq + 1] = d end
					end
					domains = uniq
					local cfg = req_config()
					if not cfg then
						res.msg = "读取配置失败。"
					else
						for _, d in ipairs(domains) do
							local owner = domain_owner(d, doc.groups, cfg)
							if owner then res.msg = d .. " 已在 " .. owner .. " 组里。" break end
						end
						if res.msg == "" then
							local old_groups = copy_groups(doc.groups)
							doc.groups[#doc.groups + 1] = { name = name, outbound = outbound, domains = domains }
							local ok, err = custom_groups_apply(cfg, old_groups, doc)
							if ok then
								res.ok = true
								res.msg = "已创建自定义组 " .. name .. " 并重启。"
							else
								res.msg = "保存失败：" .. (err or "")
							end
						end
					end
				end
			end
		end
		http.prepare_content("application/json")
		http.write_json(res)
		return
	elseif act == "custom_group_del" then
		-- 删除自定义组（AJAX）：删组定义＋同步删规则＋保存＋重启
		local name = (http.formvalue("name") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local res = { ok = false, msg = "" }
		if name == "" then
			res.msg = "组名不能为空。"
		else
			local doc = read_custom_groups()
			local idx = nil
			for i, g in ipairs(doc.groups) do
				if g.name == name then idx = i break end
			end
			if not idx then
				res.msg = "组不存在。"
			else
				local cfg = req_config()
				if not cfg then
					res.msg = "读取配置失败。"
				else
					local old_groups = copy_groups(doc.groups)
					table.remove(doc.groups, idx)
					local ok, err = custom_groups_apply(cfg, old_groups, doc)
					if ok then
						res.ok = true
						res.msg = "已删除自定义组 " .. name .. " 并重启。"
					else
						res.msg = "保存失败：" .. (err or "")
					end
				end
			end
		end
		http.prepare_content("application/json")
		http.write_json(res)
		return
	elseif act == "custom_group_outbound" then
		-- 改自定义组出口（AJAX）：改组定义＋同步规则＋保存＋重启
		local name = (http.formvalue("name") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local outbound = http.formvalue("outbound") or ""
		local res = { ok = false, msg = "" }
		if name == "" or outbound == "" then
			res.msg = "组名与出口不能为空。"
		else
			local doc = read_custom_groups()
			local grp = nil
			for _, g in ipairs(doc.groups) do
				if g.name == name then grp = g break end
			end
			if not grp then
				res.msg = "组不存在。"
			elseif grp.outbound == outbound then
				res.msg = "出口未变。"
			else
				local cfg = req_config()
				if not cfg then
					res.msg = "读取配置失败。"
				else
					-- 校验出口是配置里真实存在的 outbound
					local valid = false
					if cfg.outbounds then
						for _, o in ipairs(cfg.outbounds) do
							if o.tag == outbound then valid = true break end
						end
					end
					if not valid then
						res.msg = "出口不存在：" .. outbound
					else
						local old_groups = copy_groups(doc.groups)
						grp.outbound = outbound
						local ok, err = custom_groups_apply(cfg, old_groups, doc)
						if ok then
							res.ok = true
							res.msg = "组 " .. name .. " 出口已改为 " .. outbound .. " 并重启。"
						else
							res.msg = "保存失败：" .. (err or "")
						end
					end
				end
			end
		end
		http.prepare_content("application/json")
		http.write_json(res)
		return
	elseif act == "custom_group_domain" then
		-- 自定义组域名增删（AJAX）：改组定义＋同步规则＋保存＋重启；跨组/AI 组查重
		local name = (http.formvalue("name") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local op = http.formvalue("op") or ""
		local domain = (http.formvalue("domain") or ""):gsub("^%s+", ""):gsub("%s+$", ""):lower()
		local res = { ok = false, msg = "" }
		if name == "" then
			res.msg = "组名不能为空。"
		elseif domain == "" then
			res.msg = "域名不能为空。"
		elseif not valid_domain(domain) then
			res.msg = "域名格式不正确（如 example.com）。"
		else
			local doc = read_custom_groups()
			local grp = nil
			for _, g in ipairs(doc.groups) do
				if g.name == name then grp = g break end
			end
			if not grp then
				res.msg = "组不存在。"
			else
				local cfg = req_config()
				if not cfg then
					res.msg = "读取配置失败。"
				else
					if op == "add" then
						local exists = false
						for _, d in ipairs(grp.domains) do if d == domain then exists = true break end end
						if exists then
							res.msg = domain .. " 已在 " .. name .. " 组里。"
						else
							local owner = domain_owner(domain, doc.groups, cfg)
							if owner then
								res.msg = domain .. " 已在 " .. owner .. " 组里。"
							else
								local old_groups = copy_groups(doc.groups)
								grp.domains[#grp.domains + 1] = domain
								local ok, err = custom_groups_apply(cfg, old_groups, doc)
								if ok then
									res.ok = true
									res.msg = "已添加 " .. domain .. " 到 " .. name .. " 组并重启。"
								else
									res.msg = "保存失败：" .. (err or "")
								end
							end
						end
					elseif op == "del" then
						local found = false
						for i = #grp.domains, 1, -1 do
							if grp.domains[i] == domain then table.remove(grp.domains, i) found = true end
						end
						if not found then
							res.msg = domain .. " 不在 " .. name .. " 组里。"
						else
							local old_groups = copy_groups(doc.groups)
							local ok, err = custom_groups_apply(cfg, old_groups, doc)
							if ok then
								res.ok = true
								res.msg = "已从 " .. name .. " 组删除 " .. domain .. " 并重启。"
							else
								res.msg = "保存失败：" .. (err or "")
							end
						end
					else
						res.msg = "未知操作。"
					end
				end
			end
		end
		http.prepare_content("application/json")
		http.write_json(res)
		return
	elseif act == "autostart" then
		local want = http.formvalue("enabled") == "1"
		if want then
			sys.call("uci set sing-box.main.enabled='1'; uci commit sing-box; " .. INIT .. " enable")
		else
			sys.call("uci set sing-box.main.enabled='0'; uci commit sing-box; " .. INIT .. " disable")
		end
		st = get_state()
		if want then st.message = "开机自启已开启（服务未启动时仍需点“启动”才会立即运行）。"
		else st.message = "开机自启已关闭。" end
	elseif act == "latency" then
		-- 只读缓存立即返回，不阻塞（uhttpd 单线程，同步测速会卡住整个 UI）；
		-- 先看后台刷新是否已完成（有则组装新缓存），再按需触发一次后台刷新，
		-- 页面随后轮询拿新值
		local doc = try_finish_latency() or read_json(LAT_CACHE) or { google = "", youtube = "", baidu = "", github = "", ts = 0 }
		local running = sb_running()
		if running then
			trigger_latency_refresh()
		else
			-- 服务未运行：直接写空值缓存（带新时间戳），页面显示“服务未运行”
			local empty = { google = "", youtube = "", baidu = "", github = "", ts = os.time() }
			write_file(LAT_CACHE, jsonc.stringify(empty))
			doc = empty
		end
		http.prepare_content("application/json")
		http.write_json(doc)
		return
	elseif act == "traffic" then
		-- 当前选中节点 + 实时连接：返回 JSON，页面用 AJAX 刷新
		local doc = { groups = clash_groups() or {}, connections = clash_connections() or {} }
		-- O1：节点延迟（node_lat）由 clash_latency() 经 O2 共享缓存取（复用本次已抓
		-- 的 /proxies 文档，不新增请求）；ping 兜底随同回填，首屏不再同步算。
		local latmap = clash_latency() or {}
		doc.node_lat = latmap
		doc.ping_lat = ping_lat_for_page(ping_servers(get_nodes(), latmap), latmap)
		-- 网络健康：后台探针已完成的组装进缓存（traffic 10 秒轮询带回，首屏不阻塞）；
		-- 缓存过期（60 秒）时触发一次后台刷新，约 8 秒后下一轮 poll 带回新值。
		doc.health = health_for_traffic()
		-- 状态页摘要用（traffic 轮询带回，10 秒刷新）；节点页表仍用 doc.groups
		doc.summary = clash_summary(doc.groups, clash_scheme_now())
		-- 锁定态“当前模式”行的订阅/延迟也随这路刷新走（不用锁定那一刻的快照）；
		-- 只在真正锁定时才回 manual，避免未锁定也覆盖 A/B 行
		local tcfg = req_config()
		if tcfg and manual_is_locked(tcfg) then
			local mi = clash_manual_info()
			if mi then doc.manual = mi end
		end
		-- 功能 1：快照延迟历史（复用本次已抓的 /proxies 文档，不另发请求），
		-- 并把换节点历史与节点延迟历史回给页面（折线图与切换列表用）
		latency_history_snapshot(clash_proxies_doc())
		local hist = read_json(LAT_HIST_FILE) or {}
		doc.switches = (type(hist) == "table" and hist.switches) or {}
		doc.lat_hist = (type(hist) == "table" and hist.tags) or {}
		-- 推荐节点（节点页表用）：基于刚快照过的延迟历史；不达标的组无推荐字段。
		-- now/delay 原字段保留（状态页摘要与其它口径不受影响）。
		merge_recommendations(doc.groups, doc.lat_hist)
		http.prepare_content("application/json")
		http.write_json(doc)
		return
	elseif act == "runtime" then
		-- 运行数据：返回 JSON，页面每 5 秒轮询（总量差值算实时上下行速度）
		local doc = runtime_stats()
		http.prepare_content("application/json")
		http.write_json(doc)
		return
	elseif act == "ip" then
		-- IP 地址：直连 IP 与代理 IP（成功缓存 5 分钟；?force=1 跳过缓存实时查）
		local doc = ip_info(http.formvalue("force") == "1")
		http.prepare_content("application/json")
		http.write_json(doc)
		return
	elseif act == "trace" then
		-- 规则追踪诊断（功能 2）：DNS + 静态规则 + 真实请求 + 实测路由；
		-- 用户主动点的诊断动作，同步跑（curl 上限 10 秒 + 慢速取证 1 秒），
		-- 与 sub_test 同款同步做法（不是每页加载都跑的后台刷新）
		local input = http.formvalue("host") or ""
		local resp = { ok = false }
		local host, curl_url, port = trace_parse_host(input)
		if not host then
			resp.error = "请输入域名或 URL（如 www.google.com 或 https://www.youtube.com/）。暂不支持纯 IP。"
		else
			local cfg = req_config()
			if not cfg then
				resp.error = "读取配置失败。"
			else
				local ips = trace_dns(host)
				local ctx = { host = host, ips = ips, port = port or 443 }
				local st_walk = trace_static_walk(cfg, ctx)
				local qurl = "'" .. curl_url:gsub("'", "'\\''") .. "'"
				local w = sys.exec("curl -s -o /dev/null -w '%{http_code} %{time_total} %{remote_ip}' --socks5-hostname 127.0.0.1:1080 --max-time 10 " .. qurl .. " 2>/dev/null") or ""
				local parts = {}
				for p in w:gmatch("%S+") do parts[#parts + 1] = p end
				local ground = nil
				if #ips > 0 then ground = trace_ground_truth(host, port) end
				resp.ok = true
				resp.host = host
				resp.dns = ips
				resp.static = {
					idx = st_walk.idx,
					outbound = st_walk.outbound,
					text = st_walk.rule and trace_rule_text(st_walk.rule) or "",
					before = st_walk.before,
					final = st_walk.final or false,
				}
				-- 注意：经 SOCKS 时 curl 的 %{remote_ip} 是代理本机 127.0.0.1，
				-- 不是目标 IP，故不返回 ip；目标 IP 见上方的 DNS 解析行
				resp.real = { code = parts[1] or "000", time = parts[2] or "" }
				if ground then resp.ground = { rule = ground.rule, chains = ground.chains } end
			end
		end
		http.prepare_content("application/json")
		http.write_json(resp)
		return
	elseif act == "save_config" then
		local content = http.formvalue("config") or ""
		if content == "" then
			st.errmsg = "配置为空，未保存。"
		elseif #content > MAX_CONFIG then
			st.errmsg = "配置过大（超过 512 KiB），未保存。"
		else
			if not write_file(TMPFILE, content) then
				st.errmsg = "无法写入临时文件，未保存。"
			else
				local mode = (sys.exec("stat -c %a " .. CONFFILE .. " 2>/dev/null") or ""):gsub("%s+$", "")
				if mode ~= "" then sys.call("chmod " .. mode .. " " .. TMPFILE .. " 2>/dev/null") end
				local rc = sys.call(PROG .. " check -c " .. TMPFILE .. " >" .. CHECKOUT .. " 2>&1")
				if rc == 0 then
					sys.call("mv " .. TMPFILE .. " " .. CONFFILE)
					-- O3：配置已换盘，清掉当次请求内的配置缓存再取状态
					drop_req_config()
					st = get_state()
					st.message = "配置已保存并通过校验。"
				else
					local out = read_file(CHECKOUT) or ""
					os.remove(TMPFILE)
					if #out > 2000 then out = out:sub(1, 2000) .. "……" end
					st.errmsg = "校验未通过，未写入。"
					st.check_output = out
				end
			end
		end
	elseif act == "backup_export" then
		-- 导出备份：把当前配置、订阅、节点、方案名、自启与自动更新开关打成一个 JSON 文件下载
		local backup = build_backup()
		if not backup.config then
			st.errmsg = "读取配置失败，无法导出备份。"
		else
			local s = jsonc.stringify(backup, true)
			local fn = "sing-box-backup-" .. os.date("%Y%m%d-%H%M%S") .. ".json"
			http.header("Content-Disposition", "attachment; filename=\"" .. fn .. "\"")
			http.prepare_content("application/json")
			http.write(s)
			return
		end
	elseif act == "backup_import" then
		-- 导入备份：先校验备份里的配置，通过才写入并重启；通不过原样不动
		if upload_err then
			st.errmsg = upload_err
		elseif upload_data == "" then
			st.errmsg = "未收到备份文件，请先选择文件再点“导入备份”。"
		else
			local ok, backup = pcall(jsonc.parse, upload_data)
			if not ok or type(backup) ~= "table" then
				st.errmsg = "备份文件不是有效的 JSON，未导入。"
			elseif backup.format ~= "sing-box-backup" then
				st.errmsg = "这不是 sing-box 备份文件（缺少格式标记），未导入。"
			elseif type(backup.config) ~= "table" then
				st.errmsg = "备份文件里没有配置内容，未导入。"
			else
				local ok2, err2 = save_config_checked(backup.config)
				if not ok2 then
					st.errmsg = "备份里的配置校验未通过，未导入：" .. (err2 or "")
				else
					-- 写订阅与节点（有才写，缺了就跳过）
					if type(backup.subscriptions) == "table" then
						if write_file(SUBSFILE, jsonc.stringify(backup.subscriptions, true)) then
							sys.call("chmod 600 " .. SUBSFILE .. " 2>/dev/null")
						end
					end
					if type(backup.nodes) == "table" then
						write_file(NODESFILE, jsonc.stringify(backup.nodes, true))
						-- O3：nodes.json 已换盘，清掉当次请求内的节点缓存再渲染
						drop_req_nodes()
					end
					-- 恢复手动节点（有才写；不恢复它的话下次订阅刷新会把手动节点清掉）
					if type(backup.manual_nodes) == "string" then
						if write_file(MANUAL_NODES_FILE, backup.manual_nodes) then
							sys.call("chmod 600 " .. MANUAL_NODES_FILE .. " 2>/dev/null")
						end
					end
					-- 恢复 UCI（方案名、自启）
					if type(backup.uci) == "table" then
						local uci = require("luci.model.uci").cursor()
						if backup.uci.enabled == "1" or backup.uci.enabled == "0" then
							uci:set("sing-box", "main", "enabled", backup.uci.enabled)
						end
						if backup.uci.scheme_a_name and backup.uci.scheme_a_name ~= "" then
							uci:set("sing-box", "main", "scheme_a_name", backup.uci.scheme_a_name)
						end
						if backup.uci.scheme_b_name and backup.uci.scheme_b_name ~= "" then
							uci:set("sing-box", "main", "scheme_b_name", backup.uci.scheme_b_name)
						end
						uci:commit("sing-box")
						if backup.uci.enabled == "1" then sys.call(INIT .. " enable") else sys.call(INIT .. " disable") end
					end
					-- 恢复订阅自动更新开关
					if backup.sub_auto ~= nil then
						local crontab = "/etc/crontabs/root"
						local lines = {}
						local cur = read_file(crontab) or ""
						for line in (cur .. "\n"):gmatch("([^\n]*)\n") do
							if not line:find("sub-refresh-cron", 1, true) then
								if line ~= "" then lines[#lines + 1] = line end
							end
						end
						if backup.sub_auto then lines[#lines + 1] = SUB_CRON_LINE end
						if write_file(crontab, table.concat(lines, "\n") .. "\n") then
							sys.call("/etc/init.d/cron restart 2>/dev/null; /etc/init.d/cron reload 2>/dev/null")
						end
					end
					-- 重启服务（保留自启）
					local rc = restart_preserve_autostart()
					sys.call("sleep 3")
					st = get_state()
					if st.running then
						st.message = "备份已导入并通过校验，服务已重启。"
					else
						st.errmsg = "备份已导入但重启失败（init 脚本返回码 " .. tostring(rc) .. "），请用 SSH 检查。"
					end
				end
			end
		end
	elseif act == "sub_add" then
		local tag = (http.formvalue("tag") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local url = (http.formvalue("url") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		if tag == "" or url == "" then
			st.errmsg = "订阅名与 URL 都不能为空，未添加。"
		else
			local subs = get_subs()
			local dup = false
			for _, s in ipairs(subs) do if s.tag == tag then dup = true end end
			if dup then
				st.errmsg = "已存在同名订阅“" .. tag .. "”，未添加。"
			else
				subs[#subs + 1] = {tag = tag, url = url}
				if write_file(SUBSFILE, jsonc.stringify({subscriptions = subs}, true)) then
					sys.call("chmod 600 " .. SUBSFILE .. " 2>/dev/null")
					st.message = "订阅“" .. tag .. "”已添加（未拉取，请点“刷新”导入节点）。"
				else
					st.errmsg = "写入订阅文件失败。"
				end
			end
		end
	elseif act == "sub_del" then
		local tag = http.formvalue("tag") or ""
		local subs = get_subs()
		local kept_subs = {}
		for _, s in ipairs(subs) do if s.tag ~= tag then kept_subs[#kept_subs + 1] = s end end
		if #kept_subs == #subs then
			st.errmsg = "未找到订阅“" .. tag .. "”。"
		elseif write_file(SUBSFILE, jsonc.stringify({subscriptions = kept_subs}, true)) then
			sys.call("chmod 600 " .. SUBSFILE .. " 2>/dev/null")
			st.message = "订阅“" .. tag .. "”已删除（节点仍在配置里，如需清除请刷新其余订阅或手动编辑）。"
		else
			st.errmsg = "写入订阅文件失败。"
		end
	elseif act == "sub_edit" then
		-- 订阅编辑：改名（级联三处）与改 URL/UA（刷新+重启）
		local old_tag = http.formvalue("old_tag") or ""
		local new_tag = (http.formvalue("new_tag") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local new_url = (http.formvalue("new_url") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local ua_mode = http.formvalue("ua_mode") or ""
		local new_ua_text = (http.formvalue("new_ua") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local new_ua, ua_err = nil, nil
		if ua_mode == "default" then new_ua = nil
		elseif ua_mode == "none" then new_ua = ""
		elseif ua_mode == "custom" then
			if new_ua_text == "" then ua_err = "自定义 UA 不能为空（要恢复默认请选“默认”，要不传 -A 请选“不传 -A”）。"
			else new_ua = new_ua_text end
		else ua_err = "UA 选项无效，未修改。" end
		if ua_err then
			st.errmsg = ua_err
		else
			local ok, msg = sub_edit_apply(old_tag, new_tag, new_url, new_ua)
			if ok then st.message = msg else st.errmsg = msg end
		end
	elseif act == "node_add" then
		-- 手动添加节点：粘贴链接（一行一条，只收 vless/trojan/anytls/hysteria2），去重后追加进文件再重建
		local raw = http.formvalue("links") or ""
		local existing = get_manual_links()
		local have = {}
		for _, l in ipairs(existing) do have[l] = true end
		local added, bad, dup = 0, 0, 0
		for line in (raw .. "\n"):gmatch("([^\r\n]*)\n") do
			line = line:gsub("^%s+", ""):gsub("%s+$", "")
			if line ~= "" then
				if not parse_manual_link(line) then
					bad = bad + 1
				elseif have[line] then
					dup = dup + 1
				else
					existing[#existing + 1] = line
					have[line] = true
					added = added + 1
				end
			end
		end
		if added == 0 then
			if bad > 0 and dup == 0 then st.errmsg = "没有可添加的节点（" .. bad .. " 条链接格式不支持，只收 vless://、trojan://、anytls://、hysteria2://）。"
			elseif dup > 0 and bad == 0 then st.errmsg = "没有可添加的节点（" .. dup .. " 条已存在，重复跳过）。"
			elseif bad > 0 and dup > 0 then st.errmsg = "没有可添加的节点（" .. bad .. " 条格式不支持，" .. dup .. " 条重复）。"
			else st.errmsg = "没有输入节点链接，未添加。" end
		elseif write_file(MANUAL_NODES_FILE, table.concat(existing, "\n") .. "\n") then
			sys.call("chmod 600 " .. MANUAL_NODES_FILE .. " 2>/dev/null")
			local ok, err, _, fb_info = rebuild_with_manual()
			if not ok then
				st.errmsg = "节点已写入文件，但重建配置失败（" .. (err or "未知错误") .. "），配置未改动。"
			else
				local msg = "已添加 " .. added .. " 条手动节点，配置已校验通过并保存；服务正在运行时请点“重启”生效。"
				if bad > 0 then msg = msg .. "（" .. bad .. " 条格式不支持已跳过）" end
				if dup > 0 then msg = msg .. "（" .. dup .. " 条重复已跳过）" end
				if fb_info and fb_info.removed then
					msg = msg .. "锁定的节点“" .. fb_info.removed .. "”已被订阅移除，已切到“" .. fb_info.fallback .. "”。"
				end
				st.message = msg
			end
		else
			st.errmsg = "写入手动节点文件失败。"
		end
	elseif act == "node_del" then
		-- 手动删除节点：按 tag 删一条（tag 后缀 -N 是重建去重加的，匹配时先剥掉）
		local tag = http.formvalue("tag") or ""
		local base = tag:gsub("%-%d+$", "")
		local links = get_manual_links()
		local kept = {}
		local removed = 0
		for _, link in ipairs(links) do
			local ob = parse_manual_link(link)
			if removed == 0 and ob and (ob.tag == tag or ob.tag == base) then
				removed = removed + 1
			else
				kept[#kept + 1] = link
			end
		end
		if removed == 0 then
			st.errmsg = "未找到手动节点“" .. tag .. "”。"
		elseif write_file(MANUAL_NODES_FILE, table.concat(kept, "\n") .. (#kept > 0 and "\n" or "")) then
			sys.call("chmod 600 " .. MANUAL_NODES_FILE .. " 2>/dev/null")
			local ok, err, _, fb_info = rebuild_with_manual()
			if not ok then
				st.errmsg = "节点已从文件删除，但重建配置失败（" .. (err or "未知错误") .. "），配置未改动。"
			else
				local msg = "手动节点“" .. tag .. "”已删除，配置已校验通过并保存；服务正在运行时请点“重启”生效。"
				if fb_info and fb_info.removed then
					msg = msg .. "锁定的节点“" .. fb_info.removed .. "”已被订阅移除，已切到“" .. fb_info.fallback .. "”。"
				end
				st.message = msg
			end
		else
			st.errmsg = "写入手动节点文件失败。"
		end
	elseif act == "node_edit" then
		-- 手动节点编辑：替换原始链接后重建（与 node_add/node_del 同款）
		local old_link = http.formvalue("old_link") or ""
		local new_link = (http.formvalue("new_link") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local ok, msg = manual_node_edit_apply(old_link, new_link)
		if ok then st.message = msg else st.errmsg = msg end
	elseif act == "sub_refresh" then
		local ok, err, stats, failed, zero, preserved, fb_info = refresh_all_subscriptions()
		if not ok then
			st.errmsg = err or "刷新失败。"
			if zero and #zero > 0 then
				st.errmsg = st.errmsg .. "（以下订阅拉取成功但解析出 0 节点：" .. table.concat(zero, "、") .. "）"
			end
		else
			local msg = "刷新完成：共 " .. tostring(stats.total) .. " 个节点（"
			local parts = {}
			for _, g in ipairs({"us", "hk", "jp", "tw", "sg", "other", "apro"}) do
				if stats[g] and stats[g] > 0 then parts[#parts + 1] = GROUP_LABEL[g] .. " " .. stats[g] end
			end
			msg = msg .. table.concat(parts, "、") .. "）。"
			if #failed > 0 then msg = msg .. "失败订阅：" .. table.concat(failed, "、") .. "（其节点未更新）。" end
			if zero and #zero > 0 then msg = msg .. "0 节点订阅：" .. table.concat(zero, "、") .. "（拉取成功但无节点，疑似订阅失效）。" end
			if preserved then
				local pp = {}
				for tag, n in pairs(preserved) do pp[#pp + 1] = tag .. " " .. n .. " 个旧节点" end
				if #pp > 0 then msg = msg .. "已保留：" .. table.concat(pp, "、") .. "。" end
			end
			-- 锁定的节点被订阅移除时已回落（同地区优先，否则 warp-masque），面板提示
			if fb_info and fb_info.removed then
				msg = msg .. "锁定的节点“" .. fb_info.removed .. "”已被订阅移除，已切到“" .. fb_info.fallback .. "”。"
			end
			msg = msg .. "配置已校验通过并保存；服务正在运行时请点“重启”生效。"
			st.message = msg
		end
	elseif act == "sub_test" then
		-- 测通单个订阅：拉取一次并数节点，只测不保存
		local tag = http.formvalue("tag") or ""
		local subs = get_subs()
		local sub = nil
		for _, s in ipairs(subs) do if s.tag == tag then sub = s end end
		if not sub then
			st.errmsg = "未找到订阅“" .. tag .. "”。"
		else
			local url = sub.url
			local tmp = "/tmp/sb-sub-test.txt"
			local codefile = "/tmp/sb-sub-test.code"
			local qurl = "'" .. url:gsub("'", "'\\''") .. "'"
			local t0 = os.time()
			local rc = sys.call("curl -s --max-time 15" .. sub_ua_arg(sub) .. " -o " .. tmp .. " -w '%{http_code}' " .. qurl .. " 2>/dev/null > " .. codefile)
			local code = (read_file(codefile) or ""):gsub("%s+$", "")
			local text = read_file(tmp) or ""
			local dt = os.time() - t0
			os.remove(tmp)
			os.remove(codefile)
			if rc ~= 0 or text == "" then
				st.errmsg = "订阅“" .. tag .. "”测通失败（HTTP " .. (code ~= "" and code or "无响应") .. "，耗时 " .. dt .. " 秒），请检查订阅 URL 是否过期。"
			else
				local nodes = parse_subscription_text(text)
				st.message = "订阅“" .. tag .. "”测通成功：HTTP " .. code .. "，耗时 " .. dt .. " 秒，可解析 " .. #nodes .. " 个节点（未保存，仅测试）。"
			end
		end
	elseif act == "sub_autorefresh" then
		-- 订阅自动更新开关：每天 04:00 跑 cron 刷新
		local want = http.formvalue("enabled") == "1"
		local crontab = "/etc/crontabs/root"
		local lines = {}
		local cur = read_file(crontab) or ""
		for line in (cur .. "\n"):gmatch("([^\n]*)\n") do
			if not line:find("sub-refresh-cron", 1, true) then
				if line ~= "" then lines[#lines + 1] = line end
			end
		end
		if want then lines[#lines + 1] = SUB_CRON_LINE end
		if write_file(crontab, table.concat(lines, "\n") .. "\n") then
			sys.call("/etc/init.d/cron restart 2>/dev/null; /etc/init.d/cron reload 2>/dev/null")
			st = get_state()
			if want then st.message = "订阅自动更新已开启：每天 04:00 自动刷新（失败或 0 节点时不更新，成功后自动重启生效）。"
			else st.message = "订阅自动更新已关闭。" end
		else
			st.errmsg = "写入 crontab 失败，开关未改动。"
		end
	elseif act == "scheme" then
		-- 分流方案切换（AJAX，不重启）：只调 clash_api 切 scheme 选择器；
		-- 同时把 scheme 选择器的 default 同步到新方案并保存配置（不重启，
		-- 只影响下次启动时的初始选中），使将来重启后仍回到本次切换的方案。
		-- A = warp-masque，B = other（订阅节点，warp-masque 兜底），Q = warp-quic（H3）。
		-- 锁定时拒绝切换（避免只改国外一条导致半解锁的不一致态）。
		-- 服务未运行时：先把新方案写进配置 default，再启动服务（启动后即走新方案），
		-- 点切换按钮一步到位，不用先点启动再点切换。
		local want = http.formvalue("name") or ""
		local resp = { ok = false }
		if want ~= "a" and want ~= "b" and want ~= "q" then
			resp.error = "方案参数错误。"
		else
			local cfg = req_config()
			if not cfg then
				resp.error = "读取配置失败。"
			elseif manual_is_locked(cfg) then
				resp.error = "已锁定手动节点，请先恢复自动选择再切换方案。"
			else
				local target = (want == "b") and "other" or (want == "q") and "warp-quic" or "warp-masque"
				-- 旧配置（国外规则未迁到 scheme 选择器）一并迁移：只迁三个已知方案值
				local idx = foreign_rule_index(cfg)
				if idx then
					local o = cfg.route.rules[idx].outbound or ""
					if o == "warp-masque" or o == "warp-quic" or o == "other" then cfg.route.rules[idx].outbound = SCHEME_TAG end
				end
				if cfg.route then
					local f = cfg.route.final or ""
					if f == "warp-masque" or f == "warp-quic" or f == "other" then cfg.route.final = SCHEME_TAG end
				end
				-- 先把 default 同步进配置文件（只影响下次启动），再切运行态；
				-- 配置保存失败则不切换，避免运行态与配置文件脱节
				scheme_ensure_selector(cfg, target)
				ensure_other_backup(cfg)
				local ok, err = save_config_checked(cfg)
				if not ok then
					resp.error = "保存配置失败，未切换：" .. (err or "")
				else
					local started = false
					if not st.running then
						-- 未运行：启动服务（新方案已写进 default，启动后即走新方案）
						sys.call("uci set sing-box.main.enabled='1' && uci commit sing-box && " .. INIT .. " enable && " .. INIT .. " start")
						-- 等 Clash API 就绪并确认 scheme 已是目标（最多约 15 秒）
						local now = nil
						for _ = 1, 15 do
							sys.call("sleep 1")
							if sb_running() then
								now = clash_scheme_now()
								if now == target then break end
							end
						end
						if not sb_running() then
							resp.error = "启动失败，请看下方状态，或用 SSH 看日志。"
						elseif now ~= target then
							-- 启动了但选择器未落在目标上：再显式切一次
							local ok2, err2 = clash_set_scheme(target)
							if not ok2 then
								resp.error = "已启动，但切换未生效：" .. (err2 or "")
							else
								started = true
							end
						else
							started = true
						end
					else
						local ok2, err2 = clash_set_scheme(target)
						if not ok2 then
							resp.error = err2 or "切换失败。"
						else
							started = true
						end
					end
					if started then
						local an, bn, qn = scheme_names()
						resp.ok = true
						resp.now = want
						resp.scheme_now = target
						if want == "b" then
							resp.name = bn
							if st.running then
								resp.message = "已切换到“" .. bn .. "”：国外流量走订阅节点（other 组），warp-masque 兜底（不重启，即时生效）。"
							else
								resp.message = "已启动并切换到“" .. bn .. "”：国外流量走订阅节点（other 组），warp-masque 兜底。"
							end
						elseif want == "q" then
							resp.name = qn
							if st.running then
								resp.message = "已切换到“" .. qn .. "”：国外流量走 warp-quic（H3）（不重启，即时生效）。"
							else
								resp.message = "已启动并切换到“" .. qn .. "”：国外流量走 warp-quic（H3）。"
							end
						else
							resp.name = an
							if st.running then
								resp.message = "已切换到“" .. an .. "”：国外流量走 warp-masque（H2）（不重启，即时生效）。"
							else
								resp.message = "已启动并切换到“" .. an .. "”：国外流量走 warp-masque（H2）。"
							end
						end
					end
				end
			end
		end
		http.prepare_content("application/json")
		http.write_json(resp)
		return
	elseif act == "scheme_rename" then
		-- 分流方案改名：只改显示名，不动规则与出口
		local a = (http.formvalue("scheme_a_name") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local b = (http.formvalue("scheme_b_name") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		if a == "" and b == "" then
			st.errmsg = "两个名字都为空，未改动。"
		else
			local sys2 = require("luci.sys")
			local cmds = {}
			if a ~= "" then cmds[#cmds + 1] = "uci set sing-box.main.scheme_a_name='" .. a:gsub("'", "'\\''") .. "'" end
			if b ~= "" then cmds[#cmds + 1] = "uci set sing-box.main.scheme_b_name='" .. b:gsub("'", "'\\''") .. "'" end
			cmds[#cmds + 1] = "uci commit sing-box"
			sys2.call(table.concat(cmds, "; ") .. " 2>/dev/null")
			st = get_state()
			st.message = "方案名称已保存。"
		end
	elseif act == "rule_add" then
		local kind = http.formvalue("kind") or "domain_suffix"
		local value = (http.formvalue("value") or ""):gsub("^%s+", ""):gsub("%s+$", "")
		local outbound = http.formvalue("outbound") or "warp-masque"
		if value == "" then
			st.errmsg = "匹配值不能为空，未添加。"
		else
			local cfg = req_config()
			if not cfg then
				st.errmsg = "读取配置失败。"
			else
				local rule = {outbound = outbound}
				if kind == "domain_suffix" then
					local list = {}
					for d in value:gmatch("[^,%s]+") do list[#list + 1] = d end
					rule.domain_suffix = list
				elseif kind == "domain_keyword" then
					local list = {}
					for d in value:gmatch("[^,%s]+") do list[#list + 1] = d end
					rule.domain_keyword = list
				elseif kind == "source_ip_cidr" then
					rule.source_ip_cidr = {value}
				elseif kind == "port" then
					rule.port = tonumber(value) or value
				elseif kind == "geosite" then
					rule.geosite = {value}
				elseif kind == "geoip" then
					rule.geoip = {value}
				elseif kind == "ip_cidr" then
					rule.ip_cidr = {value}
				else
					st.errmsg = "未知匹配类型。"
					rule = nil
				end
				if rule then
					cfg.route = cfg.route or {}
					cfg.route.rules = cfg.route.rules or {}
					-- 新规则插在 final 代理规则之前、国内直连规则之后（即倒数第 3 条之前）；
					-- 简单起见插到最后一条（geosite-geolocation-!cn）之前
					local rules = cfg.route.rules
					local pos = #rules
					if pos >= 1 then
						table.insert(rules, pos, rule)
					else
						rules[#rules + 1] = rule
					end
					local ok, err = save_config_checked(cfg)
					if ok then st.message = "规则已添加并通过校验。"
					else st.errmsg = "添加规则失败：" .. (err or "") end
				end
			end
		end
	elseif act == "rule_del" then
		local idx = tonumber(http.formvalue("idx") or "")
		local cfg = req_config()
		if not cfg or not cfg.route or not cfg.route.rules then
			st.errmsg = "读取配置失败。"
		elseif not idx or idx < 1 or idx > #cfg.route.rules then
			st.errmsg = "规则序号无效。"
		elseif is_protected_rule(cfg.route.rules[idx]) then
			st.errmsg = "这是保护规则（102 / VM / Tailscale 排除），不可删除。"
		else
			table.remove(cfg.route.rules, idx)
			local ok, err = save_config_checked(cfg)
			if ok then st.message = "规则已删除并通过校验。"
			else st.errmsg = "删除规则失败：" .. (err or "") end
		end
	elseif act == "rule_move" then
		local idx = tonumber(http.formvalue("idx") or "")
		local dir = http.formvalue("dir") or "up"
		local cfg = req_config()
		if not cfg or not cfg.route or not cfg.route.rules then
			st.errmsg = "读取配置失败。"
		elseif not idx or idx < 1 or idx > #cfg.route.rules then
			st.errmsg = "规则序号无效。"
		elseif idx == 1 and dir == "up" then
			st.errmsg = "已是第一条，无法上移（102 排除必须保持第一）。"
		elseif is_protected_rule(cfg.route.rules[idx]) and idx == 1 then
			st.errmsg = "第一条是 102 排除保护规则，不可移动。"
		else
			local rules = cfg.route.rules
			local j = (dir == "up") and (idx - 1) or (idx + 1)
			if j < 1 or j > #rules then
				st.errmsg = "无法移动（已到边界）。"
			elseif is_protected_rule(rules[j]) and j == 1 then
				st.errmsg = "不能移到 102 排除规则之前。"
			else
				rules[idx], rules[j] = rules[j], rules[idx]
				local ok, err = save_config_checked(cfg)
				if ok then st.message = "规则顺序已调整并通过校验。"
				else st.errmsg = "调整顺序失败：" .. (err or "") end
			end
		end
	elseif act == "set_manual" then
		-- 手动切节点：已迁移时只调 clash_api 拨开关＋同步配置，不重启；
		-- 未迁移时先一次性装机迁移（改规则指开关），重启一次生效，
		-- 之后锁定/恢复永不重启。
		local node = http.formvalue("node") or ""
		local resp = { ok = false }
		if node == "" then
			resp.error = "未指定节点。"
		elseif not st.running then
			resp.error = "服务未运行，请先启动 sing-box。"
		else
			local cfg = req_config()
			if not cfg then
				resp.error = "读取配置失败。"
			else
				-- 先校验节点在 manual 选择器的应有成员里（订阅刷新后改名/删节点即不在）；
				-- 不在直接报错，不动配置、不重启。
				if not manual_has_node(cfg, node) then
					resp.error = "节点不在 manual 选择器里（可能是订阅刷新后改名），请恢复自动选择后重试。"
				end
				-- 未迁移：一次性装机迁移并重启一次（之后永不重启）
				local did_migrate_restart = false
				if not resp.error and not route_switches_present(cfg) then
					local ok, err = route_switch_migrate(cfg)
					if not ok then
						resp.error = "装机迁移失败：" .. (err or "")
					else
						local rc = restart_preserve_autostart()
						sys.call("sleep 3")
						st = get_state()
						if not st.running then
							resp.error = "迁移后重启失败（init 脚本返回码 " .. tostring(rc) .. "），请用 SSH 检查。"
						else
							did_migrate_restart = true
							cfg = req_config()
							if not cfg then resp.error = "迁移后读取配置失败，请刷新页面后重试。" end
						end
					end
				end
				-- API 先、配置后：先把 3 个开关拨到 manual（不重启），
				-- 再同步配置（开关 default=manual、manual default=锁定节点、锁文件），
				-- 最后置 manual 选择器的 now。任何一步失败都报错，
				-- 开关已拨的保持，重试可补齐（不留半截状态的静默）。
				if not resp.error then
					local was_locked = manual_is_locked(cfg)
					local ok, err = route_switches_set(true)
					if not ok then
						resp.error = err or "切换开关失败。"
					else
						local ok2, err2
						if was_locked then
							-- 已锁定：只同步 manual default（开关 default 已是 manual）
							manual_ensure_selector(cfg, node)
							ok2, err2 = save_config_checked(cfg)
						else
							ok2, err2 = route_switches_lock_config(cfg, node)
						end
						if not ok2 then
							resp.error = "开关已拨到手动，但保存配置失败（" .. (err2 or "未知错误") .. "），重启后可能恢复自动。"
						else
							local ok3, err3 = clash_set_manual(node)
							if ok3 then
								resp.ok = true
								resp.now = node
								if did_migrate_restart then
									resp.message = "已锁定到节点（本次装机迁移重启了一次，之后切换不再重启）。"
								elseif was_locked then
									resp.message = "已切换到节点（不重启，即时生效）。"
								else
									resp.message = "已锁定到节点（不重启，即时生效）。"
								end
							else
								resp.error = err3 or "切换失败。"
							end
						end
					end
				end
			end
		end
		http.prepare_content("application/json")
		http.write_json(resp)
		return
	elseif act == "restore_auto" then
		-- 恢复自动选择：已迁移时只调 clash_api 把 3 个开关拨回自动目标，不重启；
		-- 服务未运行时跳过 API、只改配置；未迁移时走旧路（改配置＋重启一次）。
		local cfg = req_config()
		if not cfg then
			st.errmsg = "读取配置失败。"
		elseif not manual_is_locked(cfg) then
			st.message = "当前已是自动选择（urltest），无需恢复。"
		elseif route_switches_present(cfg) then
			local ok, err = true, nil
			if st.running then
				ok, err = route_switches_set(false)
			end
			if not ok then
				st.errmsg = err or "切换开关失败。"
			else
				local ok2, err2 = route_switches_unlock_config(cfg)
				if not ok2 then
					st.errmsg = "开关已拨回自动，但保存配置失败（" .. (err2 or "未知错误") .. "），重启后可能恢复锁定。"
				else
					manual_remove_state()
					-- 解锁后回到上锁前所在的方案：scheme default 在上锁时已记下，
					-- 不重启时 scheme 的 urltest 历史仍在，无需重新测速
					local d = scheme_default(cfg)
					local an, bn, qn = scheme_names()
					local back_name = nil
					if d == "warp-masque" then back_name = an
					elseif d == "warp-quic" then back_name = qn
					elseif d == "other" then back_name = bn end
					if back_name then
						st.message = "已恢复自动选择，回到锁定前的方案“" .. back_name .. "”（urltest 各组自动选最快，不重启，即时生效）。"
					else
						st.message = "已恢复自动选择（urltest 各组自动选最快，不重启，即时生效）。"
					end
				end
			end
		else
			local ok, err = manual_restore(cfg)
			if not ok then
				st.errmsg = "恢复失败：" .. (err or "")
			else
				-- 解锁后回到上锁前所在的方案：scheme default 在上锁时已记下，
				-- 重启后 scheme 从 default 恢复；提示里写明回到哪个方案
				local d = scheme_default(cfg)
				local an, bn, qn = scheme_names()
				local back_name = nil
				if d == "warp-masque" then back_name = an
				elseif d == "warp-quic" then back_name = qn
				elseif d == "other" then back_name = bn end
				local rc = restart_preserve_autostart()
				sys.call("sleep 3")
				st = get_state()
				if st.running then
					if back_name then
						st.message = "已恢复自动选择，回到锁定前的方案“" .. back_name .. "”（urltest 各组自动选最快）。重启后各组需重新测速（约 1–3 分钟）。"
					else
						st.message = "已恢复自动选择（urltest 各组自动选最快）。重启后各组需重新测速（约 1–3 分钟）。"
					end
				else
					st.errmsg = "配置已恢复但重启失败（init 脚本返回码 " .. tostring(rc) .. "），请用 SSH 检查。"
				end
			end
		end
	else
		st.errmsg = "未知操作。"
	end

	st.nodes = get_nodes()
	st.subs = get_subs()
	local cfg = req_config()
	st.rules = (cfg and cfg.route and cfg.route.rules) or {}
	st.custom_groups = (read_custom_groups() or {}).groups or {}
	st.rules = filter_custom_group_rules(st.rules, st.custom_groups)
	-- O1：同 page()，POST 后重渲染不再同步等 Clash API，延迟/摘要/锁定行由 traffic AJAX 回填
	st.clash_lat = nil
	st.ping_lat = {}
	st.manual_now = nil
	st.manual_sub = ""
	st.manual_delay = nil
	luci.template.render("sing-box/sing-box", st)
end
