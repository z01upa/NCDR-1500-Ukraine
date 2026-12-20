# Відтворити OMEGA 014

Вихідна ревізія: `288cf80cd6c202a3af82839ab9ba3f97dd750842`. Використовуйте окремі чисті робочі копії й власні законні оригінальні вхідні дані. Не публікуйте ROM, диски, витягнуті секції, вихідні дорожні або адресні дані. Не створюйте ISO для встановлення цими командами.

## 853 успадковані тести

Python 3.12, PyPcode 3.3.3, PyOsmium 4.2.0. Еталони ROM і BeNeLux підготуйте приватно за [відтворенням GENESIS 001](../genesis_001/REPLAY.uk.md) та [інструкцією OMEGA 006](../omega_absolute_006/ROM-REFERENCE.uk.md). Команди використовують незмінні тести восьми залежних ревізій та OMEGA 013:

| Ревізія | Git SHA |
|---|---|
| 013 | `288cf80cd6c202a3af82839ab9ba3f97dd750842` |
| 012 | `ba7a065e29b121d5e3042fecd96a658ebe558119` |
| 011 | `f3811485a3f76977114d70ed045037f89980812b` |
| 010 | `8f8da17b0b6a5df0e9b2c189e4860fc991714601` |
| 009 | `8768613593da0e81b8aa71d5d656eb06712d28c3` |
| 008 | `bb77e78e59eed93179345b1d4cd2a11f5c69a387` |
| 007 | `547ae45cc486e1aa4175e2dacd371287b5d22064` |
| 006 | `2875b66de35029b05fa3d7714e6a9797087bbc90` |
| 005 | `8d6a884638d8426c2827a63d80ef1a1646106bfc` |

```sh
bash replay_immutable_014.sh REPO013 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 \
  DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR
python -B public_manifest_014.py . --check
```

Повтор із двома засівами: **853/853 + 853/853**, нуль пропусків. Див. [журнал OMEGA 013](regression/OMEGA013-REGRESSION-014.log) і [SHA-256 повного набору журналів](regression/REGRESSION-853.json). Це регресія, не докази нових штатних функцій. Генеровані набори для встановлення не створювалися.

## Суворий H26

```sh
for seed in random 827; do
  PYTHONHASHSEED="$seed" python -B \
    "$REPO013/research/omega-native-open-blocker-001/omega_absolute_009/release-engineering/map_factory_009.py" \
    build --repo "$REPO008" --lane h26 --h26-zip "$H26_ZIP" \
    --mf002-zip "$MF002_ZIP" --output "$PRIVATE/out-$seed.NON_DRIVABLE"
done
diff -qr "$PRIVATE/out-random.NON_DRIVABLE" "$PRIVATE/out-827.NON_DRIVABLE"
```

Точний хеш джерельних вхідних ZIP: H26 `a5ffd7ad50fa88d5d7a687bded1161c9364b3f7f5f29209da11ef565b59edf36`, MF002 `65df1fde8df793f876fea93237149ffb9c90a0180ade5e02d8f701cdb3e9e039`. Початковий суворий MP0: `d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13`. Вхідний BeNeLux CD_7184: `0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd`.

Побайтове порівняння двох суворих збірок і SHA-256 усіх 42 приватних виходів: [квитанція H26](regression/H26-TWIN-014.json). Запобіжник випуску на суворому комплекті повернув код 3.
