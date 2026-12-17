"""Supplement to stationary.check_receipt, not an acceptance decision."""
ISO = '0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd'
MP0 = '5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'

def identifier(value):
    return type(value) is int and value > 0 or type(value) is str and bool(value.strip())

def review(doc):
    if (doc['role'], doc['image_sha256'], doc['mp0_sha256']) != ('original', ISO, MP0):
        raise ValueError('wrong control')
    if doc['stationary'] is not True or doc['unmodified'] is not True:
        raise ValueError('not stationary stock')
    if doc['environment'] not in ('NCDR1500','WinCE2.12_SH4_stock'):
        raise ValueError('environment')
    events = doc['events']
    if len(events) != 12:
        raise ValueError('two cycles')
    for event in events:
        if not all(identifier(event[k]) for k in ('session','provider')):
            raise ValueError('ambiguous session/provider')
        if event['event'] in ('register','version','address') and not identifier(event['identity']):
            raise ValueError('ambiguous db identity')
        if event['event'] == 'read':
            if type(event['bytes_read']) is not int or event['bytes_read'] <= 0:
                raise ValueError('ambiguous byte count')
    return ('PHYSICAL_REVIEW_ONLY' if doc['environment']=='NCDR1500'
            else 'SOFTWARE_REVIEW_ONLY')
