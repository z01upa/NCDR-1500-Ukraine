# MAP FACTORY v2.4 LAB

Функціональні точки входу:

* `mp0/dated_mp0_029.py build|verify`: з пінованої геометрії до
  фізичних полів з типізованими ключами та реєстром утримань.
* `resource/domains029.py` → `resource/read_domains029.py`:
  фізична компіляція і незалежне читання пошукових файлів.
* `provider/verify_cross_029.py`: випадковий доступ і пошук
  через фізичні байти MP0, FEA та шести адресних ролей.
* `nav/multiscale_029.py` та `nav/physical_viewer_029.py`:
  складання та перегляд діагностичного графічного шару.
* `master/converge_029.py` (H26) і `master/profile_029.py`
  (датовані профілі): монтаж фактичних виходів і незалежні
  перевірки. `master/factory_029.py index-h26|source|physical`
  відтворює та читає двосторонній локатор.
* `master/factory_029.py release-guard`: повертає код 3,
  `BLOCKER 001 / NO_GO`; випускного шляху немає.

[Команди, вхідні дані та залежності](REPRODUCE.uk.md) ·
[Результати та обмеження](README.uk.md).
