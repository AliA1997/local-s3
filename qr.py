"""A minimal QR code encoder: version 5, error correction L, mask 0, up to 106 bytes."""
SIZE, DATA, CHECK = 37, 108, 26
FORMAT = 0b111011111000100  # level L, mask 0, with its own error correction


def _multiply(x: int, y: int) -> int:
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        z ^= ((y >> i) & 1) * x
    return z


def check_bytes(data: bytes) -> bytes:
    """Reed-Solomon error correction over GF(256)."""
    generator, root = [0] * (CHECK - 1) + [1], 1
    for _ in range(CHECK):
        for j in range(CHECK):
            generator[j] = _multiply(generator[j], root)
            if j + 1 < CHECK:
                generator[j] ^= generator[j + 1]
        root = _multiply(root, 2)
    rest = [0] * CHECK
    for b in data:
        factor = b ^ rest.pop(0)
        rest.append(0)
        rest = [r ^ _multiply(g, factor) for r, g in zip(rest, generator)]
    return bytes(rest)


def encode(text: str) -> list[list[bool]]:
    """Return rows of modules, True for dark, without the quiet zone."""
    raw = text.encode()
    if len(raw) > DATA - 2:
        raise ValueError("too long for this QR code")
    bits = f"0100{len(raw):08b}" + "".join(f"{b:08b}" for b in raw) + "0000"
    data = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    data += bytes([0xEC, 0x11] * DATA)[:DATA - len(data)]
    stream = "".join(f"{b:08b}" for b in data + check_bytes(data)) + "0" * 7

    grid: list[list[bool | None]] = [[None] * SIZE for _ in range(SIZE)]

    def put(x: int, y: int, dark) -> None:
        if 0 <= x < SIZE and 0 <= y < SIZE:
            grid[y][x] = bool(dark)

    for i in range(SIZE):
        put(6, i, i % 2 == 0)
        put(i, 6, i % 2 == 0)
    for cx, cy in ((3, 3), (SIZE - 4, 3), (3, SIZE - 4)):  # finder patterns with their borders
        for dx in range(-4, 5):
            for dy in range(-4, 5):
                put(cx + dx, cy + dy, max(abs(dx), abs(dy)) not in (2, 4))
    for dx in range(-2, 3):
        for dy in range(-2, 3):
            put(30 + dx, 30 + dy, max(abs(dx), abs(dy)) != 1)
    for i in range(15):
        bit = FORMAT >> i & 1
        if i < 6:
            put(8, i, bit)
        elif i < 8:
            put(8, i + 1, bit)
        elif i == 8:
            put(7, 8, bit)
        else:
            put(14 - i, 8, bit)
        if i < 8:
            put(SIZE - 1 - i, 8, bit)
        else:
            put(8, SIZE - 15 + i, bit)
    put(8, SIZE - 8, True)

    at = 0
    for right in (*range(SIZE - 1, 6, -2), 5, 3, 1):  # zigzag up and down in column pairs
        upward = ((SIZE - 1 - right) // 2 if right > 6 else (SIZE - 2 - right) // 2) % 2 == 0
        for step in range(SIZE):
            y = SIZE - 1 - step if upward else step
            for x in (right, right - 1):
                if grid[y][x] is None:
                    grid[y][x] = (stream[at] == "1") ^ ((x + y) % 2 == 0)
                    at += 1
    assert at == len(stream)
    return grid
