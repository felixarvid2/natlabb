//! Letar upp DHCP-klientens processer på deras argument.

/// Pid för alla processer som har `arg` som ett helt argument.
pub fn with_arg(arg: &str) -> Vec<u32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|p| {
            std::fs::read(format!("/proc/{p}/cmdline"))
                .is_ok_and(|c| c.split(|b| *b == 0).any(|a| a == arg.as_bytes()))
        })
        .collect()
}

/// Skriver vilken AppArmor-profil `dhclient` med pid-filen `pidfile` körs
/// med, och kräver att profilen är tvingande när den är laddad.
pub fn check_dhclient_profile(pidfile: &str) {
    let pid = with_arg(pidfile);
    assert_eq!(pid.len(), 1, "en dhclient väntades för {pidfile}: {pid:?}");
    let profile = std::fs::read_to_string(format!("/proc/{}/attr/current", pid[0])).unwrap_or_default();
    eprintln!("dhclient körs med profilen: {}", profile.trim());
    let loaded = std::fs::read_to_string("/sys/kernel/security/apparmor/profiles")
        .is_ok_and(|p| p.contains("sbin/dhclient") || p.contains("sbin.dhclient") || p.contains("}dhclient"));
    if loaded {
        assert!(
            profile.trim().ends_with("(enforce)"),
            "profilen är inte tvingande: {profile}"
        );
    }
}
