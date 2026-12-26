#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
对上游生成的 sr_cnip_ad.conf 打上自定义补丁（幂等，可重复执行）：

  [General]
    dns-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query
    dns-fallback-system = https://dns.alidns.com/dns-query, https://doh.pub/dns-query
    dns-direct-system = https://dns.alidns.com/dns-query, https://doh.pub/dns-query
    ipv6 = false
    prefer-ipv6 = false
    dns-direct-fallback-proxy = false
    use-local-host-item-for-proxy = false
    udp-policy-not-supported-behaviour = REJECT
    block-quic = all-proxy

  [Rule]
    第一条规则插入 RULE-SET,...,Reject.list,REJECT
    最后一条 DOMAIN-SUFFIX,...,Reject 之后插入
        DOMAIN-SET,https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Shadowrocket/Global/Global_Domain.list,PROXY,force-remote-dns
    FINAL,proxy  ->  FINAL,proxy,force-remote-dns

用法: python3 patch_sr_cnip_ad.py <path/to/sr_cnip_ad.conf>
找不到锚点(如 FINAL,proxy 或最后一条 Reject)会报错退出(非 0)，避免静默改坏。
"""
import re
import sys

GENERAL_KV = [
    ("ipv6", "false"),
    ("prefer-ipv6", "false"),
    ("dns-server", "https://dns.alidns.com/dns-query, https://doh.pub/dns-query"),
    ("dns-fallback-system", "https://dns.alidns.com/dns-query, https://doh.pub/dns-query"),
    ("dns-direct-system", "https://dns.alidns.com/dns-query, https://doh.pub/dns-query"),
    ("dns-direct-fallback-proxy", "false"),
    ("use-local-host-item-for-proxy", "false"),
    ("udp-policy-not-supported-behaviour", "REJECT"),
    ("block-quic", "all-proxy"),
]

FIRST_RULE = ("RULE-SET,https://raw.githubusercontent.com/DuskWander87/"
              "shadowrocket-config/main/rules/Reject.list,REJECT")
GLOBAL_DOMAIN_RULE = ("DOMAIN-SET,https://cdn.jsdelivr.net/gh/blackmatrix7/"
                      "ios_rule_script@master/rule/Shadowrocket/Global/"
                      "Global_Domain.list,PROXY,force-remote-dns")
FINAL_PROXY = "FINAL,proxy,force-remote-dns"

# 紧跟第一条规则之后的自定义域名规则（first-match：REJECT 在前，强制走代理在后）
REJECT_BLOCK = [
    "DOMAIN-SUFFIX,sentry.io,REJECT",
    "DOMAIN-SUFFIX,appsflyersdk.com,REJECT",
]
FORCE_REMOTE_DNS_BLOCK = [
    "DOMAIN-SUFFIX,forter.com,PROXY,force-remote-dns",
    "DOMAIN-SUFFIX,qa1fdg.net,PROXY,force-remote-dns",
    "DOMAIN-SUFFIX,cnouyi.pizza,PROXY,force-remote-dns",
    "DOMAIN-SUFFIX,bytepluscdn.com,PROXY,force-remote-dns",
    "DOMAIN-SUFFIX,byteplusvod.com,PROXY,force-remote-dns",
    "DOMAIN-SUFFIX,tobsnssdk.com,PROXY,force-remote-dns",
    # 币安系疑似克隆/备用登录页基础设施（qa1fdg.net 同族，2026-12-25 补充）
    "DOMAIN-SUFFIX,devfdg.net,PROXY,force-remote-dns",
    "DOMAIN-SUFFIX,toolsfdg.net,PROXY,force-remote-dns",
    "DOMAIN-SUFFIX,marketwebb.me,PROXY,force-remote-dns",
    "DOMAIN-SUFFIX,bmwweb.biz,PROXY,force-remote-dns",
    "DOMAIN-SUFFIX,yshyqxx.com,PROXY,force-remote-dns",
]

# 大型开源规则集引用（blackmatrix7/ios_rule_script）：
#   Advertising.list + Advertising_Domain.list —— 广告/追踪域名 (REJECT)
#   其中涵盖 .sentry.io / .forter.com / .toblog.tobsnssdk.com 等
AD_BLOCK_BLOCK = [
    "RULE-SET,https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Shadowrocket/Advertising/Advertising.list,REJECT",
    "DOMAIN-SET,https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Shadowrocket/Advertising/Advertising_Domain.list,REJECT",
]

# blackmatrix7 Binance 规则集（币安系域名，走代理 + 强制远程 DNS）
BINANCE_BLOCK = [
    "RULE-SET,https://cdn.jsdelivr.net/gh/blackmatrix7/ios_rule_script@master/rule/Shadowrocket/Binance/Binance.list,PROXY,force-remote-dns",
]

REJECT_RULE = re.compile(r"^DOMAIN-SUFFIX,[^,]+,[Rr]eject\s*$")
FINAL_OLD = re.compile(r"^FINAL\s*,\s*proxy\s*$", re.I)
FINAL_NEW = re.compile(r"^FINAL\s*,\s*proxy\s*,\s*force-remote-dns\s*$", re.I)


def find_section(lines, name):
    """返回 [section] 的内容起止下标 (content_start, content_end)"""
    header = None
    for i, l in enumerate(lines):
        if l.strip() == "[%s]" % name:
            header = i
            break
    if header is None:
        raise SystemExit("ERROR: section [%s] not found" % name)
    end = len(lines)
    for j in range(header + 1, len(lines)):
        if re.match(r"^\s*\[[^\]]+\]\s*$", lines[j]):
            end = j
            break
    return header, header + 1, end


def patch_general(lines):
    hdr, s, e = find_section(lines, "General")
    content = lines[s:e]
    wanted_lc = {k.lower(): (k, v) for k, v in GENERAL_KV}
    seen = set()
    out = []
    for l in content:
        m = re.match(r"^\s*([A-Za-z0-9_-]+)\s*=", l)
        key = m.group(1).lower() if m else None
        if key in wanted_lc:
            if key in seen:
                continue
            seen.add(key)
            k, v = wanted_lc[key]
            out.append("%s = %s" % (k, v))
        else:
            out.append(l)
    # 去掉末尾空行，再追加缺失键
    while out and not out[-1].strip():
        out.pop()
    for k, v in GENERAL_KV:
        if k.lower() not in seen:
            out.append("%s = %s" % (k, v))
    lines[s:e] = out


def patch_rule(lines):
    hdr, s, e = find_section(lines, "Rule")
    content = lines[s:e]

    # 5.6 第一条规则
    if not any(l.strip() == FIRST_RULE for l in content):
        content.insert(0, FIRST_RULE)

    # 自定义域名规则：紧跟第一条规则之后（sentry.io / appsflyersdk.com -> REJECT；
    # forter.com / qa1fdg.net -> 强制走代理+远端 DNS）
    first_idx = next(i for i, l in enumerate(content) if l.strip() == FIRST_RULE)
    missing = [r for r in (REJECT_BLOCK + FORCE_REMOTE_DNS_BLOCK + AD_BLOCK_BLOCK + BINANCE_BLOCK)
               if not any(l.strip() == r for l in content)]
    if missing:
        content[first_idx + 1:first_idx + 1] = missing

    # 5.2 最后一条 DOMAIN-SUFFIX ... Reject 之后插入 Global_Domain 规则
    if not any(l.strip() == GLOBAL_DOMAIN_RULE for l in content):
        last = None
        for i, l in enumerate(content):
            if REJECT_RULE.match(l.strip()):
                last = i
        if last is None:
            raise SystemExit("ERROR: no DOMAIN-SUFFIX,<x>,Reject rule found in [Rule]")
        content.insert(last + 1, GLOBAL_DOMAIN_RULE)

    # 5.3 FINAL,proxy -> FINAL,proxy,force-remote-dns
    final_idx = None
    for i, l in enumerate(content):
        if FINAL_OLD.match(l.strip()):
            final_idx = i
            break
    if final_idx is not None:
        content[final_idx] = FINAL_PROXY
    elif not any(FINAL_NEW.match(l.strip()) for l in content):
        raise SystemExit("ERROR: FINAL,proxy rule not found in [Rule]")

    lines[s:e] = content


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_sr_cnip_ad.py <conf-file>")
    path = sys.argv[1]
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    lines = text.splitlines()
    patch_general(lines)
    patch_rule(lines)
    new_text = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
    if new_text == text:
        print("no changes:", path)
        return
    with open(path, "w", encoding="utf-8") as f:
        f.write(new_text)
    print("patched:", path)


if __name__ == "__main__":
    main()

# (ops) 触发手动同步测试时留下的注释行；不影响补丁逻辑
