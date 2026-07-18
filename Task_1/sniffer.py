from scapy.all import sniff, IP, TCP, UDP

def process_packet(packet):
    if IP in packet:
        print("=" * 60)
        print("Source IP:", packet[IP].src)
        print("Destination IP:", packet[IP].dst)

        if TCP in packet:
            print("Protocol: TCP")
            print("Source Port:", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)

        elif UDP in packet:
            print("Protocol: UDP")
            print("Source Port:", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)

        else:
            print("Protocol:", packet[IP].proto)

        print("Payload:")
        print(bytes(packet.payload))

print("Starting packet capture...")
sniff(prn=process_packet, store=False) 

# The sniff function Listen for every 
# traffic and invokes process_packet() for 
# every captured packet, without storing them into memory

#The def function examines each packet, 
# identifies its protocol, extracts 
# useful information like IP addresses, ports, and payload, 
# and prints it.
