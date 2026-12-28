import sys; sys.path.insert(0,'.')
import numpy as np
from sklearn.metrics import roc_auc_score
from src.ingest.mock_generator import generate
from src.schema import columns as K
from src.schema.validate import trainable
from src.config import load_config
from src.evaluate import splits as S
df = generate(seed=42)
print(len(df), df[K.DEVICE_ID].nunique(), df[K.LABEL_BINARY].mean())
print(df[K.RESEARCH_CLASS].value_counts().to_dict())
work = trainable(df)
y = work[K.LABEL_BINARY].values
for scope in ['all']:
    res={}
    for f in K.FEATURE_COLS:
        a = roc_auc_score(y, work[f].values); res[f]=max(a,1-a)
    for f,a in sorted(res.items(), key=lambda x:-x[1]): print(f"{a:.3f} {K.GROUP_OF_FEATURE[f]} {f}")
cfg=load_config()
sp=S.make_split(work, strategy='group', seed=42, test_size=0.3, val_size=0.2, min_windows_per_device=1)
print({k:sp.diagnostics[k] for k in ('n_train','n_val','n_test')})
