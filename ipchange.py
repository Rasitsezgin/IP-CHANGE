from subprocess import call, check_call, CalledProcessError
from os.path import isfile, basename
from os import devnull, geteuid
from sys import exit, stdout, stderr
from atexit import register
from argparse import ArgumentParser 
from json import load
from urllib.request import urlopen
from urllib.error import URLError
from time import sleep
import subprocess
import requests


class TorIptables(object):
    def __init__(self):
        self.local_dnsport = "53"  # DNSPort
        self.virtual_net = "10.0.0.0/10"  # VirtualAddrNetwork
        self.local_loopback = "127.0.0.1"  # Local loopback
        self.non_tor_net = ["192.168.0.0/16", "172.16.0.0/12"]
        self.non_tor = ["127.0.0.0/9", "127.128.0.0/10", "127.0.0.0/8"]
        self.tor_uid = subprocess.getoutput("id -ur debian-tor")  # Tor user uid
        self.trans_port = "9040"  # Tor port
        self.tor_config_file = '/etc/tor/torrc'
        self.torrc = r'''
## Inserted by %s for tor iptables rules set
## Transparently route all traffic thru tor on port %s
VirtualAddrNetwork %s
AutomapHostsOnResolve 1
TransPort %s
DNSPort %s
''' % (basename(__file__), self.trans_port, self.virtual_net, self.trans_port, self.local_dnsport)

        self.log_file = "../privacynet.log"  # Günlük dosyasının adı
        self.log = open(self.log_file, "a")  # Günlük dosyasını oluşturmak ve açmak

    def __del__(self):
        if self.log:
            self.log.close()  # Program sonlandığında günlük dosyasını kapat

    def write_log(self, message):
        if self.log:
            self.log.write(message + "\n")  # Günlük dosyasına yaz
            self.log.flush()  # Günlüğü hemen diske yaz

    def flush_iptables_rules(self):
        call(["iptables", "-F"])
        call(["iptables", "-t", "nat", "-F"])

        self.write_log("[+] Flushed iptables rules")  # Günlük

    def load_iptables_rules(self):
        self.flush_iptables_rules()
        self.non_tor.extend(self.non_tor_net)

        @register
        def restart_tor():
            fnull = open(devnull, 'w')
            try:
                tor_restart = check_call(
                    ["service", "tor", "restart"],
                    stdout=fnull, stderr=fnull)

                if tor_restart == 0:
                    print(" {0}".format(
                        "[\033[92m+\033[0m] Anonymizer status [\033[92mON\033[0m]"))
                    self.get_ip()
            except CalledProcessError as err:
                print("[!] Command failed: %s" % ' '.join(err.cmd))

        # See https://trac.torproject.org/projects/tor/wiki/doc/TransparentProxy#WARNING
        # See https://lists.torproject.org/pipermail/tor-talk/2014-March/032503.html
        call(["iptables", "-I", "OUTPUT", "!", "-o", "lo", "!", "-d", self.local_loopback, "!", "-s", self.local_loopback, "-p", "tcp", "-m", "tcp", "--tcp-flags", "ACK,FIN", "ACK,FIN", "-j", "DROP"])
        call(["iptables", "-I", "OUTPUT", "!", "-o", "lo", "!", "-d", self.local_loopback, "!", "-s", self.local_loopback, "-p", "tcp", "-m", "tcp", "--tcp-flags", "ACK,RST", "ACK,RST", "-j", "DROP"])
        call(["iptables", "-t", "nat", "-A", "OUTPUT", "-m", "owner", "--uid-owner", "%s" % self.tor_uid, "-j", "RETURN"])
        call(["iptables", "-t", "nat", "-A", "OUTPUT", "-p", "udp", "--dport", self.local_dnsport, "-j", "REDIRECT", "--to-ports", self.local_dnsport])

        for net in self.non_tor:
            call(["iptables", "-t", "nat", "-A", "OUTPUT", "-d", "%s" % net, "-j", "RETURN"])

        call(["iptables", "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", "%s" % self.trans_port])
        call(["iptables", "-A", "OUTPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
        for net in self.non_tor:
            call(["iptables", "-A", "OUTPUT", "-d", "%s" % net, "-j", "ACCEPT"])

        call(["iptables", "-A", "OUTPUT", "-m", "owner", "--uid-owner", "%s" % self.tor_uid, "-j", "ACCEPT"])
        call(["iptables", "-A", "OUTPUT", "-j", "REJECT"])

        self.write_log("[+] Loaded iptables rules")  # Günlük

    def geolocate_ip(self, ip):
        try:
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=10)
            data = response.json()
            country = data.get("country", "Unknown")
            city = data.get("city", "Unknown")
            return country, city
        except Exception as e:
            return None, None

    def get_ip(self):
        print(" [\033[92m*\033[0m] \033[93mGetting public IP, please wait...\033[0m")
        retries = 0
        my_public_ip = None
        while retries < 12 and not my_public_ip:
            retries += 1
            try:
                my_public_ip = load(urlopen('https://check.torproject.org/api/ip'))['IP']
            except URLError:
                sleep(5)
                print(" [\033[93m?\033[0m] Still waiting for IP address...")
            except ValueError:
                break
        if not my_public_ip:
            my_public_ip = subprocess.getoutput('wget -qO - ifconfig.me')
        if not my_public_ip:
            exit(" \033[91m[!]\033[0m Can't get public ip address!")

        country, city = self.geolocate_ip(my_public_ip)
        if country and city:
            print(" {0}".format("[\033[92m+\033[0m] Your IP is \033[92m%s\033[0m" % my_public_ip))
            print(" {0}".format("[\033[92m+\033[0m] Country: \033[92m%s\033[0m" % country))
            print(" {0}".format("[\033[92m+\033[0m] City: \033[92m%s\033[0m" % city))
            self.write_log(f"[+] Your IP is {my_public_ip}\n[+] Country: {country}\n[+] City: {city}")  # Günlük
        else:
            print(" {0}".format("[\033[92m+\033[0m] Your IP is \033[92m%s\033[0m" % my_public_ip))
            print(" {0}".format("[\033[93m!\033[0m] Error geolocating IP"))
            self.write_log(f"[+] Your IP is {my_public_ip}\n[!] Error geolocating IP")  # Günlük

    def change_ip(self):
        print("\n[\033[93m~\033[0m] Changing IP address...")
        call(['kill', '-HUP', '%s' % subprocess.getoutput('pidof tor')])
        sleep(3)  # Tor'un yeni devre oluşturması için bekle
        self.get_ip()


def main():
    parser = ArgumentParser(
        description='PrivacyNet - Automatic Tor IP Changer (Auto-starts with 5min interval)')
    parser.add_argument('-s', '--stop', action='store_true', help='Stop anonymizer and flush rules')
    parser.add_argument('-i', '--interval', type=int, default=300, help='IP change interval in seconds (default: 300 = 5 minutes)')
    args = parser.parse_args()

    # Root yetkisi kontrolü
    if geteuid() != 0:
        exit("\033[91m[!] This script must be run as root (use sudo)\033[0m")

    try:
        privacy_net = TorIptables()
        
        # STOP komutu
        if args.stop:
            print("\n[\033[93m!\033[0m] Stopping PrivacyNet...")
            privacy_net.flush_iptables_rules()
            print(" {0}".format("[\033[93m!\033[0m] Anonymizer status \033[91m[OFF]\033[0m"))
            privacy_net.write_log("[!] Anonymizer status [OFF]")
            exit(0)
        
        # Banner
        print("\033[92m")
        print("╔═══════════════════════════════════════════╗")
        print("║        PrivacyNet - Auto IP Changer       ║")
        print("║          Every {} seconds ({}min)         ║".format(args.interval, args.interval//60))
        print("╚═══════════════════════════════════════════╝")
        print("\033[0m")
        
        # Tor config dosyası kontrolü
        if isfile(privacy_net.tor_config_file):
            if not 'VirtualAddrNetwork' in open(privacy_net.tor_config_file).read():
                print("[\033[92m*\033[0m] Configuring Tor...")
                with open(privacy_net.tor_config_file, 'a+') as torrconf:
                    torrconf.write(privacy_net.torrc)
        
        # 1. Iptables kurallarını yükle
        print("\n[\033[92m*\033[0m] Loading iptables rules...")
        privacy_net.load_iptables_rules()
        
        # 2. İlk IP değişimi
        print("\n[\033[92m*\033[0m] Initial IP change...")
        privacy_net.change_ip()
        
        # 3. Otomatik döngü
        print("\n[\033[92m✓\033[0m] Auto IP changer started!")
        print("[\033[93m!\033[0m] Press \033[91mCTRL+C\033[0m to stop\n")
        print("─" * 50)
        
        interval = args.interval
        ip_change_count = 1
        
        try:
            while True:
                print(f"\n[\033[96m⏰\033[0m] Waiting {interval} seconds for next IP change...")
                sleep(interval)
                ip_change_count += 1
                print(f"\n[\033[92m#{ip_change_count}\033[0m] IP Change #{ip_change_count}")
                privacy_net.change_ip()
                print("─" * 50)
        except KeyboardInterrupt:
            print("\n\n[\033[91m!\033[0m] Program stopped by user")
            print("[\033[93m?\033[0m] Do you want to stop anonymizer? (iptables rules will remain)")
            print("[\033[93m→\033[0m] Run: \033[96msudo python3 {} --stop\033[0m to disable".format(__file__))
            privacy_net.write_log(f"[!] Program stopped by user after {ip_change_count} IP changes")
            
    except PermissionError as err:
        print(f"\n\033[91m[!] Permission denied: {err}\033[0m")
        print("\033[93m[!] Please run this script with sudo\033[0m")
        try:
            privacy_net.write_log(f"[!] Permission denied: {err}")
        except:
            pass
    except Exception as err:
        print(f"\n\033[91m[!] An error occurred: {err}\033[0m")
        try:
            privacy_net.write_log(f"[!] Error: {err}")
        except:
            pass

if __name__ == '__main__':
    main()
