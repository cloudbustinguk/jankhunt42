def tested(x):
    y = x + 1
    y *= 2  # jh-added
    y += 5  # jh-added
    return y


def untested(x):
    y = x - 1
    y *= 3  # jh-added
    y += 7  # jh-added
    return y
