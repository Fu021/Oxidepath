"""仅供回环测试使用的一组 tsudoku 测试密钥，来自固定版的 generate 命令。"""

SERVER_KEY = "LLp5uy2q4j9RDJ4q5-VZHnVINygGFvXKTwzon32b_M4"
SERVER_PUBLIC = "rsU7sEfJjveep-3RmjHlYA0PWO7Q38x1ToeLuK-3rgw"
ALICE_KEY = "ywqUyppVEO3auwv0efkiSG6Z9D_zQvob4HX2UusWjIg"
ALICE_CREDENTIAL = "tu30cRFfEpK_cNdGPfwVdC9XkVGHaQEVVzVO2YxLmHMyXmRvFZOvEA"


def pairs():
    server = {"type": "sudoku", "key": SERVER_KEY, "users": [{"key": ALICE_CREDENTIAL, "alias": "alice"}]}
    client = {"type": "sudoku", "server-key": SERVER_PUBLIC, "key": ALICE_KEY}
    return {
        "sudoku-v2": (server | {"udp-mode": "off"}, client | {"udp-mode": "off"}),
        "sudoku-v2-entropy": (
            server | {"udp-mode": "off", "padding-rate": 0.1},
            client | {"udp-mode": "off", "table-type": "prefer_entropy", "padding-rate": 0.1},
        ),
        "sudoku-v2-quic": (server | {"udp-mode": "force"}, client | {"udp-mode": "force"}),
        "sudoku-v2-http": (server | {"udp-mode": "off", "httpmask": {}}, client | {"httpmask": {"host": "edge.test"}}),
    }
