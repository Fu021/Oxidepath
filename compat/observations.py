"""回环实测和 CI 分片回放使用相同的 JSON 比较规则。"""


def same_value(left, right):
    # Python 的 bool 是 int 的子类，即使包在列表或对象中也会与 0、1 相等。
    if isinstance(left, bool) or isinstance(right, bool):
        return left is right
    if isinstance(left, dict):
        return (isinstance(right, dict) and left.keys() == right.keys()
                and all(same_value(value, right[key]) for key, value in left.items()))
    if isinstance(left, (list, tuple)):
        return (isinstance(right, type(left)) and len(left) == len(right)
                and all(same_value(a, b) for a, b in zip(left, right)))
    return left == right
