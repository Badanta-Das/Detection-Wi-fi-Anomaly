import scapy.all as scapy
import ctypes
import os
import winreg

print('Admin status:', bool(ctypes.windll.shell32.IsUserAnAdmin()))
print('Scapy conf.use_pcap:', scapy.conf.use_pcap)

print('\nScapy Windows interfaces:')
try:
    for iface in scapy.get_windows_if_list():
        name = iface.get('name')
        win_name = iface.get('win_name')
        desc = iface.get('description')
        guid = iface.get('guid')
        ips = iface.get('ips', [])
        print(f"  Name: {name} | WinName: {win_name} | Desc: {desc} | GUID: {guid} | IPs: {ips}")
except Exception as e:
    print('  Error getting windows if list:', e)
    for i in scapy.get_if_list():
        print('  Iface:', i)

# Check Npcap files and registry
print('\nNpcap Filesystem Check:')
npcap_sys = r'C:\Windows\System32\Npcap'
print(f"  {npcap_sys} exists: {os.path.isdir(npcap_sys)}")
for f in [r'C:\Windows\System32\wpcap.dll', r'C:\Windows\System32\Packet.dll', r'C:\Windows\System32\Npcap\wpcap.dll', r'C:\Windows\System32\Npcap\Packet.dll']:
    print(f"  {f} exists: {os.path.isfile(f)}")

print('\nNpcap Registry Check:')
try:
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\npcap\Parameters") as key:
        print("  Npcap service parameters found!")
        i = 0
        while True:
            try:
                val_name, val_data, val_type = winreg.EnumValue(key, i)
                print(f"    {val_name}: {val_data} (type={val_type})")
                i += 1
            except OSError:
                break
except Exception as e:
    print(f"  Npcap Parameters key not found or error: {e}")

try:
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Npcap") as key:
        print("  SOFTWARE\\Npcap found!")
        i = 0
        while True:
            try:
                val_name, val_data, val_type = winreg.EnumValue(key, i)
                print(f"    {val_name}: {val_data}")
                i += 1
            except OSError:
                break
except Exception as e:
    print(f"  SOFTWARE\\Npcap key not found: {e}")
