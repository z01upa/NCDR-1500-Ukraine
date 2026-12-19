# Відтворення на нових публічних джерелах OSM

Дані: © [OpenStreetMap contributors](https://www.openstreetmap.org/copyright), ODbL 1.0. Ці прямокутники покривають лише невеликі цивільні ділянки, не всі міські території. Для коротких контролів використано [офіційний API OSM 0.6](https://wiki.openstreetmap.org/wiki/API_v0.6#Retrieving_map_data_by_bounding_box:_GET_/api/0.6/map), не картографічні дані Siemens. Оригінальні API-відповіді з метаданими користувачів не публікуються. Повторне отримання змінюваного API може дати інші байти; квитанції мають точні відбитки спостережених входів і конфігурацій.

| Контроль | bbox W,S,E,N | Логічні входження / фізичні S5 |
| --- | --- | --- |
| Кривий Ріг | 33.373,47.901,33.389,47.916 | 709 / 809 |
| Дніпро | 35.023,48.453,35.036,48.464 | 897 / 1 007 |
| Пісочин | 36.108,49.957,36.124,49.967 | 402 / 443 |

Для кожного результату дві окремі чисті компіляції дали ідентичні байти; незалежний читач перевірив S5 і відхилив змішану пару Дніпро/Кривий Ріг. Працює обмежений старий записувач прямих ребер, а не новий штатний маршрутний компілятор. Проїзність, напрямок руху, повороти, граф у цілому, адреси і маршрут не підтверджені.

```sh
# З каталогу omega_absolute_007; точні значення у відповідному *.source.json.
python -B osm_profile_007.py --source "$EXACT_OSM_XML" --sha256 "$RAW_SHA" \
  --region "$LAB_REGION_ID" --bbox-e7 "$W" "$S" "$E" "$N" --output "$FRESH_INPUT"
V6="$REPO/research/omega-native-open-blocker-001/omega_absolute_006"
for seed in 137 411; do
  PYTHONHASHSEED="$seed" python -B "$V6/map_factory_006.py" --repo "$REPO" \
    --config "$FRESH_INPUT/config.json" --osm "$FRESH_INPUT/source.osm" \
    --output "$RUN/$seed.NON_DRIVABLE"
done
python -B "$V6/registry_readback.py" --repo "$REPO" --config "$FRESH_INPUT/config.json" \
  --osm "$FRESH_INPUT/source.osm" --output "$RUN/137.NON_DRIVABLE" --second "$RUN/411.NON_DRIVABLE"
```
