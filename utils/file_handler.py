"""
File Handler - File Export and Import Utilities
"""

import os
from datetime import datetime


class FileHandler:
    """Handles file operations for packet data"""

    @staticmethod
    def save_packets_to_txt(packets, filename):
        """
        Save packets to text file

        Args:
            packets (list): List of packet dictionaries
            filename (str): Output filename
        """
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                # Write header
                f.write("=" * 80 + "\n")
                f.write("Network Packet Analyzer - Packet Capture\n")
                f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Total Packets: {len(packets)}\n")
                f.write("=" * 80 + "\n\n")

                # Write each packet
                for i, packet in enumerate(packets, 1):
                    f.write(f"\n{'=' * 80}\n")
                    f.write(f"PACKET #{i}\n")
                    f.write(f"{'=' * 80}\n")
                    f.write(f"Time: {packet.get('time', 'N/A')}\n")
                    f.write(f"Direction: {packet.get('direction', 'unknown').upper()}\n")
                    f.write(f"Protocol: {packet.get('protocol', 'Unknown')}\n")
                    f.write(f"Length: {packet.get('length', 0)} bytes\n")
                    f.write(f"\n")

                    # Source information
                    f.write(f"Source:\n")
                    f.write(f"  Address: {packet.get('src', 'N/A')}\n")
                    if packet.get('src_port'):
                        f.write(f"  Port: {packet['src_port']}\n")
                    if packet.get('src_mac'):
                        f.write(f"  MAC: {packet['src_mac']}\n")
                    f.write(f"\n")

                    # Destination information
                    f.write(f"Destination:\n")
                    f.write(f"  Address: {packet.get('dst', 'N/A')}\n")
                    if packet.get('dst_port'):
                        f.write(f"  Port: {packet['dst_port']}\n")
                    if packet.get('dst_mac'):
                        f.write(f"  MAC: {packet['dst_mac']}\n")
                    f.write(f"\n")

                    # Additional information
                    if packet.get('flags'):
                        f.write(f"Flags: {packet['flags']}\n")
                    if packet.get('ttl'):
                        f.write(f"TTL: {packet['ttl']}\n")
                    if packet.get('info'):
                        f.write(f"Info: {packet['info']}\n")

                # Write summary
                f.write(f"\n\n{'=' * 80}\n")
                f.write("SUMMARY\n")
                f.write(f"{'=' * 80}\n")

                # Count by protocol
                protocols = {}
                incoming = 0
                outgoing = 0

                for packet in packets:
                    protocol = packet.get('protocol', 'Unknown')
                    protocols[protocol] = protocols.get(protocol, 0) + 1

                    direction = packet.get('direction', 'unknown')
                    if direction == 'incoming':
                        incoming += 1
                    elif direction == 'outgoing':
                        outgoing += 1

                f.write(f"\nTotal Packets: {len(packets)}\n")
                f.write(f"Incoming: {incoming}\n")
                f.write(f"Outgoing: {outgoing}\n")
                f.write(f"\nProtocol Distribution:\n")
                for protocol, count in sorted(protocols.items(), key=lambda x: x[1], reverse=True):
                    percentage = (count / len(packets)) * 100
                    f.write(f"  {protocol}: {count} ({percentage:.1f}%)\n")

                f.write(f"\n{'=' * 80}\n")
                f.write("End of Capture\n")
                f.write(f"{'=' * 80}\n")

        except Exception as e:
            raise Exception(f"Failed to save file: {str(e)}")

    @staticmethod
    def save_packets_to_csv(packets, filename):
        """
        Save packets to CSV file

        Args:
            packets (list): List of packet dictionaries
            filename (str): Output filename
        """
        try:
            import csv

            with open(filename, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)

                # Write header
                writer.writerow([
                    'Number', 'Time', 'Source', 'Source Port', 'Destination',
                    'Destination Port', 'Protocol', 'Length', 'Direction',
                    'Flags', 'TTL', 'Info'
                ])

                # Write packets
                for i, packet in enumerate(packets, 1):
                    writer.writerow([
                        i,
                        packet.get('time', 'N/A'),
                        packet.get('src', 'N/A'),
                        packet.get('src_port', ''),
                        packet.get('dst', 'N/A'),
                        packet.get('dst_port', ''),
                        packet.get('protocol', 'Unknown'),
                        packet.get('length', 0),
                        packet.get('direction', 'unknown'),
                        packet.get('flags', ''),
                        packet.get('ttl', ''),
                        packet.get('info', '')
                    ])

        except Exception as e:
            raise Exception(f"Failed to save CSV file: {str(e)}")

    @staticmethod
    def ensure_directory(directory):
        """
        Ensure directory exists

        Args:
            directory (str): Directory path
        """
        if not os.path.exists(directory):
            os.makedirs(directory)
