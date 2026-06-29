from parsers.jsonl_parser import load_jsonl
from parsers.normalizer import normalize_log

logs = load_jsonl(
    "../datasets/sysmon/execution/cmd_sharpview_pcre_net_2020-10-2920232423.jsonl"
)

normalized = normalize_log(
    logs[0],
    "execution"
)

print(normalized)