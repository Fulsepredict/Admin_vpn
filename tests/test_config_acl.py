"""
Юнит-тесты генерации конфигов Hysteria 2, Smart ACL, батчинга доменов,
режимов Google (direct/warp/split-brain), WireGuard WARP IPv4-only и upgrade.
"""

from __future__ import annotations

from test_helpers import (
    ADMIN,
    CONFIG_WITH_SECOND_PASSWORD,
    LEGACY_CONFIG,
    SETUP,
    TempConfig,
    acl_rules,
    bash,
    bash_array,
    test,
    warp_domains_from_rules,
)
from yaml_compat import YAMLSyntaxError, safe_load, safe_load_fallback


@test
def yaml_fallback_parser_handles_valid_and_rejects_broken_yaml() -> None:
    parsed = safe_load_fallback(LEGACY_CONFIG)
    assert parsed["listen"] == ":443"
    assert parsed["outbounds"][0]["socks5"]["addr"] == "127.0.0.1:40000"
    try:
        safe_load_fallback("listen: :443\nthis: is: not: valid: yaml: [\n")
    except YAMLSyntaxError:
        pass
    else:
        raise AssertionError("Битый YAML не был отклонён fallback-парсером")


@test
def warp_domain_lists_match_and_cover_full_google_ecosystem() -> None:
    setup_domains = bash_array("WARP_DOMAINS", SETUP)
    admin_domains = bash_array("RECOMMENDED_WARP_DOMAINS", ADMIN)
    setup_google = bash_array("GOOGLE_DOMAINS", SETUP)
    admin_google = bash_array("GOOGLE_DOMAINS", ADMIN)
    assert setup_domains == admin_domains, "Списки доменов в setup.sh и vpn-admin.sh расходятся"
    assert setup_google == admin_google, "GOOGLE_DOMAINS в setup.sh и vpn-admin.sh расходятся"
    assert len(setup_domains) == len(set(setup_domains)), "В списке доменов есть повторы"
    for required in (
        "google.com",
        "googleapis.com",
        "googleusercontent.com",
        "gstatic.com",
        "1e100.net",
        "youtube.com",
        "youtu.be",
        "googlevideo.com",
        "ytimg.com",
        "youtube-nocookie.com",
        "gmail.com",
        "googlemail.com",
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "googletagmanager.com",
        "antigravity.google",
        "deepmind.google",
        "pki.goog",
        "gvt1.com",
        "g.co",
        "instagram.com",
        "discord.com",
        "discordapp.com",
        "discordapp.net",
        "discord.gg",
        "discord.media",
        "discordcdn.com",
        "chatgpt.com",
        "claude.com",
        "threads.com",
    ):
        assert required in setup_domains, f"Нет обязательного домена {required}"
    for dom in setup_domains:
        assert bash('validate_domain "$D"', env={"D": dom}, check=False).returncode == 0, dom


@test
def rendered_config_with_wg_ipv4_and_socks5_is_valid() -> None:
    out_wg = bash(
        'WARP_BACKEND=wg-ipv4 render_config "TestPass_123" true', source=SETUP
    ).stdout
    parsed_wg = safe_load(out_wg)
    assert parsed_wg["listen"] == ":443"
    assert parsed_wg["ignoreClientBandwidth"] is True
    assert str(parsed_wg["udpIdleTimeout"]) == "120s"
    assert str(parsed_wg["quic"]["maxIdleTimeout"]) == "120s"
    assert parsed_wg["quic"]["disablePathMTUDiscovery"] is True
    assert parsed_wg["resolver"]["type"] == "tls"
    assert parsed_wg["resolver"]["tls"]["addr"] == "1.1.1.1:853"
    assert parsed_wg["sniff"]["enable"] is True
    assert parsed_wg["sniff"]["rewriteDomain"] is True
    assert "5228-5230" in str(parsed_wg["sniff"]["tcpPorts"])
    assert parsed_wg["outbounds"][0] == {
        "name": "warp_proxy",
        "type": "direct",
        "direct": {"mode": 4, "bindDevice": "warp", "fastOpen": False},
    }
    assert parsed_wg["outbounds"][1] == {
        "name": "direct",
        "type": "direct",
        "direct": {"mode": 4},
    }
    rules = acl_rules(parsed_wg)
    assert rules[0] == "reject(all, udp/443)"
    for ssrf in ("reject(0.0.0.0/8)", "reject(127.0.0.0/8)", "reject(192.168.0.0/16)", "reject(fc00::/7)"):
        assert ssrf in rules, f"Отсутствует SSRF-правило {ssrf}"
    assert "direct(suffix:ru)" in rules and "direct(suffix:xn--p1ai)" in rules
    assert rules[-1] == "direct(all)"
    assert len(rules) == len(set(rules))
    assert warp_domains_from_rules(rules) == bash_array("WARP_DOMAINS", SETUP)

    out_socks = bash(
        'WARP_BACKEND=socks5 render_config "TestPass_123" true', source=SETUP
    ).stdout
    parsed_socks = safe_load(out_socks)
    assert parsed_socks["outbounds"][0] == {
        "name": "warp_proxy",
        "type": "socks5",
        "socks5": {"addr": "127.0.0.1:40000"},
    }


@test
def rendered_config_without_warp_keeps_ssrf_and_refuses_warp_acl_ops() -> None:
    no_warp = bash('render_config "TestPass_123" false', source=SETUP).stdout
    parsed = safe_load(no_warp)
    assert "sniff" not in parsed
    assert parsed["resolver"]["type"] == "tls"
    assert parsed["outbounds"] == [{"name": "direct", "type": "direct", "direct": {"mode": 4}}]
    rules = acl_rules(parsed)
    assert "reject(192.168.0.0/16)" in rules and rules[-1] == "direct(all)"

    with TempConfig(no_warp) as cfg:
        env = {"CFG": cfg.bash_path}
        assert bash('config_has_base_acl "$CFG"', env=env, check=False).returncode == 0
        assert bash('config_has_acl "$CFG"', env=env, check=False).returncode != 0
        rc_add = bash('acl_add_domain "$CFG" "tiktok.com"', env=env, check=False).returncode
        assert rc_add == 3 and cfg.read() == no_warp
        proc_up = bash('upgrade_config_file "$CFG"', env=env, check=False)
        assert proc_up.returncode == 4 and proc_up.stdout.strip() == "no-acl" and cfg.read() == no_warp


@test
def sniff_quic_and_links_identical_in_both_scripts() -> None:
    for fn in ("sniff_block", "quic_block", "resolver_block"):
        assert bash(fn, source=SETUP).stdout == bash(fn, source=ADMIN).stdout
    call = 'build_links "203.0.113.7" "Pass_word-123" "ab12cd"'
    a = bash(call, source=SETUP).stdout
    b = bash(call, source=ADMIN).stdout
    assert a == b
    links = dict(line.split("\t", 1) for line in a.strip().splitlines())
    assert set(links) == {"antitspu", "hoponly", "porthop", "standard", "nopin", "official"}
    assert "203.0.113.7:25443?" in links["antitspu"] and "#Hysteria2-Static-25443" in links["antitspu"]
    assert "mport=" not in links["antitspu"]
    assert "203.0.113.7:25443?" in links["hoponly"] and "mport=20000-50000#Hysteria2-AntiTSPU-Hop" in links["hoponly"]
    assert "mport=443," not in links["hoponly"]
    assert "pinSHA256=ab12cd" in links["standard"] and "sni=bing.com" in links["standard"]
    no_pin = bash('build_links "203.0.113.7" "Pass_word-123" ""', source=ADMIN).stdout
    assert "pinSHA256" not in no_pin and "obfs=" not in no_pin
    with_obfs = bash('build_links "203.0.113.7" "Pass_word-123" "ab12cd" "Sal_Key-77"', source=ADMIN).stdout
    obfs_links = dict(line.split("\t", 1) for line in with_obfs.strip().splitlines())
    for k, url in obfs_links.items():
        assert "obfs=salamander&obfs-password=Sal_Key-77" in url, f"{k}: нет Salamander в {url}"


@test
def password_change_touches_only_auth_section() -> None:
    with TempConfig(CONFIG_WITH_SECOND_PASSWORD) as cfg:
        bash('set_auth_password "$CFG" "BrandNew_Pass9"', env={"CFG": cfg.bash_path})
        parsed = cfg.yaml()
        assert parsed["auth"]["password"] == "BrandNew_Pass9"
        assert parsed["outbounds"][0]["socks5"]["password"] == "SocksSecret999"
        for source in (SETUP, ADMIN):
            got = bash('get_auth_password "$CFG"', source=source, env={"CFG": cfg.bash_path}).stdout.strip()
            assert got == "BrandNew_Pass9"
        before = cfg.read()
        rc = bash('set_auth_password "$CFG" "bad/pass&word"', env={"CFG": cfg.bash_path}, check=False).returncode
        assert rc == 2 and cfg.read() == before


@test
def batch_domain_normalization_add_and_remove() -> None:
    out = bash(
        'parse_domain_batch "https://YouTube.com/watch?v=1, *.googlevideo.com; tiktok.com  TIKTOK.COM"',
        source=ADMIN,
    ).stdout.splitlines()
    assert out == ["youtube.com", "googlevideo.com", "tiktok.com"], out

    # Один невалидный токен в батче обязан отклонить весь батч с кодом 2
    bad = bash('parse_domain_batch "tiktok.com, bad_domain, example.org"', check=False)
    assert bad.returncode == 2 and "bad_domain" in bad.stderr, bad.stderr
    # Проверка защиты от glob-раскрытия масок *.sh по файлам текущего каталога $PWD
    glob_bad = bash('parse_domain_batch "*.sh"', check=False)
    assert glob_bad.returncode == 2 and "*.sh" in glob_bad.stderr, glob_bad.stderr

    with TempConfig(LEGACY_CONFIG) as cfg:
        env = {"CFG": cfg.bash_path}
        bash('acl_add_domains_batch "$CFG" "tiktok.com, https://*.vimeo.com/" "example.org" "tiktok.com"', env=env)
        rules = acl_rules(cfg.yaml())
        for d in ("tiktok.com", "vimeo.com", "example.org"):
            assert rules.count(f"warp_proxy(suffix:{d})") == 1
        assert rules[-1] == "direct(all)"

        # Атомарный отказ при битом токене в середине батча
        snap = cfg.read()
        rc_bad = bash('acl_add_domains_batch "$CFG" "newsite.org" "evil.com)"', env=env, check=False).returncode
        assert rc_bad == 2 and cfg.read() == snap

        bash('acl_remove_domains_batch "$CFG" "tiktok.com, example.org"', env=env)
        text_after = cfg.read()
        assert "tiktok.com" not in text_after and "example.org" not in text_after
        assert "vimeo.com" in text_after
        assert bash('acl_remove_domains_batch "$CFG" "tiktok.com"', env=env, check=False).returncode == 3


@test
def upgrade_fixes_legacy_config_and_is_idempotent() -> None:
    with TempConfig(LEGACY_CONFIG) as cfg:
        env = {"CFG": cfg.bash_path}
        out = bash('upgrade_config_file "$CFG"', env=env).stdout
        for expected in (
            "quic-tuned",
            "resolver-added",
            "sniff-added",
            "direct-ipv4-added",
            "udp443-reject-added",
            "ssrf-reject-added",
            "ru-direct-added",
            "domain-added youtube.com",
            "domain-added gmail.com",
            "domain-added antigravity.google",
            "duplicates-removed",
        ):
            assert expected in out, f"В выводе upgrade нет {expected!r}:\n{out}"
        assert "domain-added googleapis.com" not in out

        parsed = cfg.yaml()
        assert parsed["auth"]["password"] == "OldPassword123"
        assert str(parsed["udpIdleTimeout"]) == "120s"
        assert str(parsed["quic"]["maxIdleTimeout"]) == "120s"
        assert parsed["resolver"]["tls"]["addr"] == "1.1.1.1:853"
        assert "5228-5230" in str(parsed["sniff"]["tcpPorts"])
        assert parsed["outbounds"][1]["direct"]["mode"] == 4
        rules = acl_rules(parsed)
        assert rules[0] == "reject(all, udp/443)"
        assert "reject(192.168.0.0/16)" in rules
        assert len(rules) == len(set(rules)) and rules[-1] == "direct(all)"

        snap = cfg.read()
        assert bash('upgrade_config_file "$CFG"', env=env).stdout.strip() == ""
        assert cfg.read() == snap


@test
def upgrade_updates_old_sniff_ports_and_switches_warp_outbound() -> None:
    old_sniff = (
        LEGACY_CONFIG.replace("  - name: warp_proxy", "  - name: direct\n    type: direct\n  - name: warp_proxy")
        + "\nsniff:\n  enable: false\n  timeout: 2s\n  rewriteDomain: false\n  tcpPorts: 80,443\n"
    )
    with TempConfig(old_sniff) as cfg:
        env = {"CFG": cfg.bash_path}
        out = bash('upgrade_config_file "$CFG" "wg-ipv4"', env=env).stdout
        assert "sniff-enabled" in out and "sniff-ports-updated" in out and "warp-backend-wg-ipv4" in out
        parsed = cfg.yaml()
        assert "5228-5230" in str(parsed["sniff"]["tcpPorts"])
        assert parsed["outbounds"][0] == {"name": "direct", "type": "direct", "direct": {"mode": 4}}
        assert parsed["outbounds"][1]["direct"]["bindDevice"] == "warp"


@test
def google_mode_and_custom_domains_survive_upgrade_and_rerun() -> None:
    fresh = bash('WARP_BACKEND=socks5 render_config "TestPass_123" true "tiktok.com"', source=SETUP).stdout
    with TempConfig(fresh) as cfg:
        env = {"CFG": cfg.bash_path}
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "warp"
        bash('set_google_mode_in_file "$CFG" "direct"', env=env)
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "direct"
        rules = acl_rules(cfg.yaml())
        assert "direct(suffix:youtube.com)" in rules and "direct(suffix:gmail.com)" in rules
        assert "warp_proxy(suffix:chatgpt.com)" in rules and "warp_proxy(suffix:tiktok.com)" in rules

        bash('upgrade_config_file "$CFG"', env=env)
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "direct"

        custom = bash('custom_domains_from_config "$CFG"', source=SETUP, env=env).stdout.split()
        assert custom == ["tiktok.com"]
        rerendered = bash(
            'PRESERVE_GOOGLE_MODE=direct WARP_BACKEND=socks5 render_config "TestPass_123" true "tiktok.com"',
            source=SETUP,
        ).stdout
        rr_rules = acl_rules(safe_load(rerendered))
        assert "direct(suffix:youtube.com)" in rr_rules and "warp_proxy(suffix:tiktok.com)" in rr_rules
