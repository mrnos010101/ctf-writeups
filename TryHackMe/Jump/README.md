Jump is a Linux privilege escalation lab simulating a CI/CD pipeline environment with five distinct user accounts. The kill-chain requires lateral movement through each account via different misconfiguration classes: anonymous FTP upload triggering cron execution, group-writable scripts, systemd PATH hijacking, sudo misconfigurations with writable helper scripts, and GTFObins shell escapes.

Kill-chain: anonymous → recon_user → dev_user → monitor_user → ops_user → root
