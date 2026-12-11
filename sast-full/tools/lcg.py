"""Predict the next java.util.Random.nextInt() value from two consecutive outputs."""
MULT, ADD, MASK = 0x5DEECE66D, 0xB, (1 << 48) - 1


def predict_next(o1, o2):
    u1, u2 = o1 & 0xFFFFFFFF, o2 & 0xFFFFFFFF
    for low in range(1 << 16):
        seed = (u1 << 16) | low
        seed2 = (seed * MULT + ADD) & MASK
        if (seed2 >> 16) == u2:
            seed3 = (seed2 * MULT + ADD) & MASK
            out = seed3 >> 16
            return out - (1 << 32) if out >= (1 << 31) else out
    return None
