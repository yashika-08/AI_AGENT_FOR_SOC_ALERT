from parsers.jsonl_parser import load_jsonl

logs = load_jsonl(
     "../datasets/sysmon/execution/cmd_sharpview_pcre_net_2020-10-2920232423.jsonl"
)

print(type(logs))
print(len(logs))
print(logs[0])