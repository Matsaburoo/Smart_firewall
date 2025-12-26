import socket
import pandas as pd

TARGET = ("127.0.0.1", 9999)

# Load the test dataset (same location the firewall uses)
df = pd.read_csv(r"C:\Users\abder\OneDrive\Desktop\Smart Firewall\test\test_dataset.csv")

while True:
    print(df[["src_port", "dst_port", "protocol", "payload"]])

    choice = input("\nSelect row index to send (or 'q' to quit): ").strip()
    if choice.lower() == "q":
        break

    if not choice.isdigit():
        print("Invalid index.")
        continue

    idx = int(choice)
    if idx < 0 or idx >= len(df):
        print("Index out of range.")
        continue

    row = df.iloc[idx]

    # Build the packet format expected by the firewall
    msg = f"{row['src_port']}|{row['dst_port']}|{row['protocol']}|{row['payload']}"

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect(TARGET)
        s.send(msg.encode())
        print("Packet sent.")
    except Exception as e:
        print("Error:", e)
    finally:
        s.close()
