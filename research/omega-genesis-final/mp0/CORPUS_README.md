# S4/S5 stock incidence checks

The independent diagnostic reads bounded MP0 blocks and checks both local S4
incidence and S5 endpoint domains. Degree 8 fits a 20-byte record (4-byte
header and eight 16-bit references). The continuation slot may never be an
edge endpoint. This diagnostic does not claim support for degree 9+, classify
stock S4 extra references, interpret turn/side bits, or change the generic
reader or any writer. A rejection is a mismatch with the checked model, not
evidence that original media is damaged.

The exact 947b… candidate has 98/98 valid blocks, 111,138 physical S5 records,
and no 8-way nodes. Of the 242 source edges omitted for degree above 4,
224 have maximum endpoint degree 5 and 18 have degree 6. So read-only
degree-8 support cannot, on its own, restore any of those omitted edges.
Keep routing semantics, topology expansion, and output acceptance separate.

```sh
PYTHONPATH=<checkout> python3 -B corpus8.py <authorized-stock.MP0> <isolated-lab.MP0>
python3 -B -m unittest test_stock8
```
