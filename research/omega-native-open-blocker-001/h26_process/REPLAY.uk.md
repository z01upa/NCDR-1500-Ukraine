# H26 · Детерміноване відтворення

Спершу відтворіть [точні канонічні H22 дані](../h22_process/DUAL-SEARCH.uk.md), [H23 комплект](../h23_process/PHYSICAL-PACK.uk.md) та [приватний H23 typed ledger](../h24_process/REPLAY.uk.md). Альтернативні матеріали не замінюють пінованих. Не публікуйте локальні дані й не створюйте носій.

```sh
# B — поточний каталог H26, C — точні канонічні приватні H23 дані,
# L — логічні результати H22, Z — канонічний H23 лабораторний ZIP.
bash "$B/rebuild_h26.sh" "$C" "$L" "$Z" "$A"
bash "$B/rebuild_h26.sh" "$C" "$L" "$Z" "$A2"
diff -qr "$A" "$A2"
python -B "$B/stage_controls.py" "$Z" "$C/DUAL-H6.mp0lab" "$C/DUAL-CROSSWALK.private.json" "$A"
```

`$A` і `$A2` мають бути різними новими каталогами. Очікуваний SHA-256 нового лабораторного MP0: `824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642`. Повний двійковий і приватний результат перевіряється локально. Квитанція не є заміною файлу або дозволом на встановлення.

Для точних контрольних команд:
- [планувальник і нова ідентичність](ADAPTIVE-PARCEL.uk.md);
- [записувач контейнера та негативні тести](MP0-S7-CONTAINER.uk.md);
- [незалежна перевірка 7+1 ресурсів](GRAPH-RESOURCE-REISSUE.uk.md);
- [окремі нативні кроки зі свіжим MP0](NATIVE-STREET.uk.md);
- [27 оригінальних винятків IL](IL-EXCEPTION-ROOT-CAUSE.uk.md).

Для незалежного приймального аудиту:

```sh
python -B "$B/h26_accept.py" "$C/DUAL-H6.mp0lab" \
  "$A/refined/Region.NON_DRIVABLE_FIXTURE.mp0lab" "$A/H26.NON_DRIVABLE.MP0.lab" \
  "$C/DUAL-CROSSWALK.private.json" "$A/refined/NEW-CROSSWALK.private.json" \
  "$C/H23-RD-TYPED.private.json" "$L/DUAL.NON_DRIVABLE.rdlogical" "$READER" \
  --repeat-final "$A2/H26.NON_DRIVABLE.MP0.lab"
```

Нативний реплей потребує пінованих штатних модулів і PyPcode. Не запускати Python з `-O` для контрольних сценаріїв. **NO_GO.**
