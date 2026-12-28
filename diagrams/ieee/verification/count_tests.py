import unittest, collections, sys
loader = unittest.TestLoader()
suite = loader.discover('tests', top_level_dir='.')
c = collections.Counter()
def walk(s):
    for t in s:
        if isinstance(t, unittest.TestSuite): walk(t)
        else: c[t.__class__.__module__] += 1
walk(suite)
for k,v in sorted(c.items(), key=lambda x:-x[1]): print(v, k)
print('TOTAL', sum(c.values()), 'modules', len(c))
