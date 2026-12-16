import unittest
from media_profile import SIMPLE,ZONED,REGION,layout,check_recipe

def doc():
    paths = ['CDROM.TOC']+ [d+'/X' for d in sorted(REGION-{'DB'})] + ['DB/ZONE.CFG']
    paths += ['DB/CE.'+e for e in SIMPLE] + ['DB/CEZ.'+e for e in ZONED]
    return dict(disc='CD_7183',inventory=[dict(path=p) for p in paths],files_count=len(paths))

class Profile(unittest.TestCase):
    def test_bare_rd(self):
        d=doc()
        self.assertEqual(layout(d)['db_files'],23)
        next(r for r in d['inventory'] if r['path'].endswith('.RD'))['path']='DB/CEZ.RD'
        with self.assertRaisesRegex(ValueError,'stem'):
            layout(d)
    def test_conflicting_id(self):
        d=doc()
        d['disc']='CD_7190'
        with self.assertRaisesRegex(ValueError,'roots'):
            layout(d)
    def test_update_tree(self):
        d=doc()
        d['inventory'].append(dict(path='SW/X'))
        d['files_count']+=1
        with self.assertRaisesRegex(ValueError,'roots'):
            layout(d)
    def test_mg(self):
        recipe='cd db\n;copy cez.mg1 .\n'+''.join(f'copy cez.mg{i} .\nrename cez.mg{i} cez.mg{i-1}\n' for i in range(2,5))+'cd ..'
        self.assertEqual(len(check_recipe(recipe,'CE')),3)
        for bad in (recipe.replace(';',''),recipe.replace('mg4','mg3'),recipe.replace('cez.mg1','bnlz.mg1')):
            with self.assertRaisesRegex(ValueError,'sequence'):
                check_recipe(bad,'CE')
