"""Test helper: sits between leader and follower so the test can drop or replay control messages."""
import select, socket, sys
mode_file, cap_dir, dst = sys.argv[1], sys.argv[2], (sys.argv[3], int(sys.argv[4]))
a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); a.bind(("127.0.0.1", 6000))
b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); b.bind(("0.0.0.0", 0))
leader, n = None, 0
while True:
    r, _, _ = select.select([a, b], [], [], 1)
    mode = open(mode_file).read().strip()
    for s in r:
        data, addr = s.recvfrom(512)
        if s is a:
            leader = addr
            if len(data) > 8 and data[8] == 1:
                open(f"{cap_dir}/propose_{n:04d}.bin", "wb").write(data); n += 1
            if mode != "drop_all":
                b.sendto(data, dst)
        elif mode == "pass" and leader:
            a.sendto(data, leader)
