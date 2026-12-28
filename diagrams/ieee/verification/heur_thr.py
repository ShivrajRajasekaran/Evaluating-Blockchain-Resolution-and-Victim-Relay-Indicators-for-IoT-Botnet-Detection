import sys; sys.path.insert(0,'.')
import numpy as np, collections
from src.ingest.mock_generator import generate
from src.schema import columns as K
from src.schema.validate import trainable
from src.evaluate import splits as S, thresholds as T, metrics as M
from src.models.heuristic import HeuristicDetector
from src.config import load_config
cfg=load_config()
work=trainable(generate(seed=42))
sp=S.make_split(work, strategy='group', seed=42, test_size=0.3, val_size=0.2, min_windows_per_device=1)
Xtr,ytr,Xv,yv,Xt,yt=sp.matrices(K.FEATURE_COLS)
h=HeuristicDetector(3).fit(Xtr,ytr)
sv=h.predict_proba(Xv)[:,1]; st=h.predict_proba(Xt)[:,1]
print('n benign val', int((yv==0).sum()), 'k', int(np.floor(0.01*(yv==0).sum())))
print('benign val vote hist', sorted(collections.Counter(h.votes(Xv)[yv==0]).items()))
cal=T.calibrate(yv,sv,target_fpr=0.01); print(cal)
print('4/7 =',repr(4/7),' nextafter=',repr(np.nextafter(4/7,np.inf)))
print('min votes flagged on test:', h.votes(Xt)[st>=cal['threshold']].min())
print(M.score_at_threshold(yt,st,cal['threshold']))
print('test vote hist malicious', sorted(collections.Counter(h.votes(Xt)[yt==1]).items()))
