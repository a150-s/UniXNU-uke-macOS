"""Static geometry guard for the local Xiaomi Pad 7 8+128 source copy; no device I/O."""
import ast, hashlib, json, re, tomllib
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
board=tomllib.loads((ROOT/'board.toml').read_text('utf-8-sig'))
p=board['userdata']
first,last,lba=p['first_lba'],p['last_lba'],p['lba_bytes']
size=(last-first+1)*lba
expected_first=0x2d3000
expected_last=0x1d497fa
expected_size=113657229312
if (board['board']['name'],board['board']['soc'],board['board']['os_profile']) != ('uke','SM7675','macos-27.3-uke'):
    raise SystemExit('board identity mismatch')
if (first,last,lba,size)!=(expected_first,expected_last,4096,expected_size):
    raise SystemExit('8+128 userdata GPT geometry mismatch')
if board['payload']['runtime']['data_gib']!=87 or board['payload']['runtime']['enabled'] is not False:
    raise SystemExit('must preserve 87 GiB existing Data and keep runtime seed/reset path disabled')
if board['kernel']['defconfig']!='uke_defconfig':
    raise SystemExit('unexpected XNU defconfig')
root_script=(ROOT/'scripts/build-userdata-root-image.py').read_text('utf-8-sig')
tree=ast.parse(root_script)
constants={}
def const_expr(node):
    if isinstance(node,ast.Constant) and isinstance(node.value,int): return node.value
    if isinstance(node,ast.Name) and node.id in constants: return constants[node.id]
    if isinstance(node,ast.BinOp):
        a,b=const_expr(node.left),const_expr(node.right)
        if isinstance(node.op,ast.Add):return a+b
        if isinstance(node.op,ast.Sub):return a-b
        if isinstance(node.op,ast.Mult):return a*b
    raise ValueError('unexpected expression in image-size constant')
for stmt in tree.body:
    if isinstance(stmt,ast.Assign):
        for target in stmt.targets:
            if isinstance(target,ast.Name) and target.id in {'USERDATA_FIRST_LBA','USERDATA_LAST_LBA','USERDATA_LBA_BYTES','USERDATA_BYTES'}:
                constants[target.id]=const_expr(stmt.value)
if constants != {'USERDATA_FIRST_LBA':expected_first,'USERDATA_LAST_LBA':expected_last,'USERDATA_LBA_BYTES':4096,'USERDATA_BYTES':expected_size}:
    raise SystemExit('standalone userdata image builder does not match board geometry')
workflow=(ROOT/'.github/workflows/build-data-seed.yml').read_text('utf-8-sig')
if 'default: "87"' not in workflow or 'does not' not in workflow or 'existing owner' not in workflow:
    raise SystemExit('new-seed workflow guard missing')
for path in ROOT.rglob('*.py'):
    if '.git' in path.parts or '__pycache__' in path.parts: continue
    ast.parse(path.read_text('utf-8-sig'),filename=str(path))
readme=(ROOT/'README.zh-CN.md').read_text('utf-8-sig')
for phrase in ('本地限定适配','未做本机编译或实机启动验证','generation=2','192 GiB Data'):
    if phrase not in readme: raise SystemExit('local status boundary missing: '+phrase)
recovery=(ROOT/'docs/RECOVERY-LOG.md').read_text('utf-8-sig')
for phrase in ('size=221986776','skip=27740155','30,701,563'):
    if phrase not in recovery: raise SystemExit('local log example mismatch: '+phrase)
units=size//4096
ring=last-8191
if (units,ring,ring-first)!=(27748347,30701563,27740155):
    raise SystemExit('LBA/window calculation mismatch')
result={'device':'Xiaomi Pad 7 / uke / 8+128','upstream_commit':'fef32cdce8d8cd5bac0e90f5b8230b98b01f5fb6','userdata':{'first_lba':hex(first),'last_lba_inclusive':hex(last),'lba_bytes':lba,'bytes':size},'existing_data_gib':87,'runtime_seed_path_enabled':False,'recovery_window':{'absolute_lba':ring,'relative_4096_byte_skip':ring-first,'blocks':8192},'result':'static geometry and Python syntax checks passed; no kernel build, signing validation, image generation, tablet write or boot test performed'}
print(json.dumps(result,ensure_ascii=False,indent=2))

