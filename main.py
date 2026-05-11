ximport docker
import sys

def check_daemon_security(client):
    """Checks daemon-level security configurations."""
    issues = []
    try:
        info = client.info()
        security_options = info.get('SecurityOptions', [])
        
        # RULE #11 - Run Docker in rootless mode
        if not any('rootless' in opt.lower() for opt in security_options):
            issues.append("RULE #11 (MEDIUM): Docker daemon is NOT running in rootless mode.")
            
    except Exception as e:
        print(f"Failed to retrieve daemon info: {e}")
        
    return issues

def check_container_security(container):
    """Checks container-level configurations against OWASP rules."""
    issues = []
    
    attrs = container.attrs
    host_config = attrs.get('HostConfig', {})
    config = attrs.get('Config', {})
    mounts = attrs.get('Mounts', [])
    network_settings = attrs.get('NetworkSettings', {})

    # RULE #1 - Do not expose the Docker daemon socket
    for mount in mounts:
        source = mount.get('Source', '')
        if 'docker.sock' in source:
            issues.append("RULE #1 (CRITICAL): Docker socket (/var/run/docker.sock) is mounted in the container.")

    # RULE #2 - Set a user
    user = config.get('User', '')
    if not user or user == '0' or user.lower() == 'root':
        issues.append("RULE #2 (HIGH): Container is running as the default 'root' user.")

    # RULE #3 - Limit capabilities
    if host_config.get('Privileged'):
        issues.append("RULE #3 (CRITICAL): Container is running in --privileged mode.")
        
    cap_drop = host_config.get('CapDrop') or []
    if 'ALL' not in (cap.upper() for cap in cap_drop):
        issues.append("RULE #3 (MEDIUM): Container does not explicitly drop all capabilities (--cap-drop=ALL).")
        
    cap_add = host_config.get('CapAdd') or []
    if cap_add:
        issues.append(f"RULE #3 (LOW): Container has added capabilities: {', '.join(cap_add)}.")

    # RULE #4 - Prevent in-container privilege escalation
    sec_opts = host_config.get('SecurityOpt') or []
    if not any('no-new-privileges' in opt for opt in sec_opts):
        issues.append("RULE #4 (HIGH): Privilege escalation is not prevented ('no-new-privileges' is missing).")

    # RULE #5 - Be mindful of Inter-Container Connectivity
    networks = network_settings.get('Networks', {})
    if 'bridge' in networks:
        issues.append("RULE #5 (MEDIUM): Container is on the default 'bridge' network (Inter-Container Connectivity enabled by default).")

    # RULE #5a - Be careful when mapping container ports
    ports = network_settings.get('Ports') or {}
    for port, bindings in ports.items():
        if bindings:
            for binding in bindings:
                host_ip = binding.get('HostIp', '')
                if host_ip in ['0.0.0.0', '', '::']:
                    issues.append(f"RULE #5a (HIGH): Port {port} is bound to all interfaces ({host_ip or '0.0.0.0'}) instead of localhost (127.0.0.1).")

    # RULE #6 - Use Linux Security Module (seccomp, AppArmor, or SELinux)
    if sec_opts and any('unconfined' in opt.lower() for opt in sec_opts):
        issues.append("RULE #6 (HIGH): Container is running with an 'unconfined' security profile (AppArmor/Seccomp disabled).")

    # RULE #7 - Limit resources
    memory = host_config.get('Memory', 0)
    if memory == 0:
        issues.append("RULE #7 (MEDIUM): No memory limits are set.")
        
    cpu_shares = host_config.get('CpuShares', 0)
    nano_cpus = host_config.get('NanoCpus', 0)
    if cpu_shares == 0 and nano_cpus == 0:
        issues.append("RULE #7 (MEDIUM): No CPU limits are set.")

    ulimits = host_config.get('Ulimits') or []
    if not ulimits:
        issues.append("RULE #7 (LOW): No specific ulimits (like nofile or nproc) are configured.")

    restart_policy = host_config.get('RestartPolicy', {})
    if restart_policy.get('Name') == 'always':
        issues.append("RULE #7 (LOW): Restart policy is set to 'always'. Consider 'on-failure' with limits to prevent DoS.")

    # RULE #8 - Set filesystem and volumes to read-only
    if not host_config.get('ReadonlyRootfs'):
        issues.append("RULE #8 (HIGH): Container root filesystem is NOT set to read-only.")
        
    for mount in mounts:
        if mount.get('RW') is True:
            dest = mount.get('Destination', '')
            # Ignore standard pseudo-filesystems that are naturally RW in some contexts, but warn on typical mounts
            issues.append(f"RULE #8 (LOW): Volume mounted as read-write instead of read-only: {dest}")

    # RULE #12 - Utilize Docker Secrets (Check for secrets passed as Environment Variables)
    env_vars = config.get('Env') or []
    suspect_keys = ['PASSWORD', 'SECRET', 'TOKEN', 'KEY', 'CREDENTIAL', 'PASS']
    found_suspects = []
    for env in env_vars:
        key = env.split('=')[0].upper()
        if any(suspect in key for suspect in suspect_keys):
            found_suspects.append(key)
    if found_suspects:
        issues.append(f"RULE #12 (MEDIUM): Potential secrets injected via Environment Variables: {', '.join(found_suspects)}.")

    return issues

def main():
    try:
        client = docker.from_env()
    except docker.errors.DockerException as e:
        print(f"Error connecting to Docker daemon: {e}")
        sys.exit(1)

    print("=" * 60)
    print("OWASP DOCKER SECURITY SCANNER")
    print("=" * 60)

    # 1. Daemon Checks
    print("\n[+] Checking Daemon Configuration...")
    daemon_issues = check_daemon_security(client)
    if daemon_issues:
        for issue in daemon_issues:
            print(f"  [!] {issue}")
    else:
        print("  [✓] No obvious daemon misconfigurations found via SDK.")

    # 2. Container Checks
    containers = client.containers.list()
    if not containers:
        print("\nNo running containers found.")
        return

    print("\n[+] Checking Running Containers...")
    for container in containers:
        print("-" * 60)
        print(f"Container: {container.name} (ID: {container.short_id})")
        print(f"Image:     {container.image.tags[0] if container.image.tags else 'Unknown'}")
        print("-" * 60)
        
        issues = check_container_security(container)
        
        if issues:
            for issue in issues:
                print(f"  [!] {issue}")
        else:
            print("  [✓] Container meets all dynamically verifiable OWASP rules!")

    print("\n" + "=" * 60)
    print("NOTE: Some OWASP rules require out-of-band checks:")
    print("  * RULE #0: Keep Host/Docker updated (Requires vulnerability scanner).")
    print("  * RULE #9: Integrate scanning tools into CI/CD (Pipeline configuration).")
    print("  * RULE #10: Keep daemon logging at 'info' (Check /etc/docker/daemon.json).")
    print("  * RULE #13: Enhance Supply Chain Security (Image signing / SBOMs).")

if __name__ == "__main__":
    main()
