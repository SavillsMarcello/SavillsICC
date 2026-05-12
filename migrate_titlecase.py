"""
One-time migration: title-case Leader, Condo, Zone, BuildingType, Address
in dbo.PMCondo for all existing rows.

Run once from the same directory as app.py:
    python migrate_titlecase.py
"""

from app import app, db, PMCondo

def tc(value):
    if not value:
        return value
    return str(value).strip().title()

with app.app_context():
    rows = PMCondo.query.all()
    changed = 0

    for row in rows:
        updated = False

        new_leader       = tc(row.Leader)
        new_condo        = tc(row.Condo)
        new_zone         = tc(row.Zone)
        new_building     = tc(row.BuildingType)
        new_address      = tc(row.Address)

        if new_leader   != row.Leader:       row.Leader      = new_leader;   updated = True
        if new_condo    != row.Condo:        row.Condo       = new_condo;    updated = True
        if new_zone     != row.Zone:         row.Zone        = new_zone;     updated = True
        if new_building != row.BuildingType: row.BuildingType= new_building; updated = True
        if new_address  != row.Address:      row.Address     = new_address;  updated = True

        if updated:
            changed += 1

    db.session.commit()
    print(f"Done. {changed} of {len(rows)} rows updated.")
