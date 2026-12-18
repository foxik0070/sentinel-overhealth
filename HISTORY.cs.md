# Historie změn

## 2026.12.007

- Název hostitele ze souboru hosts se před použitím kontroluje: projdou jen písmena, číslice, `.`, `-` a `_` (a nesmí začínat `-`), ostatní se přeskočí. Dřív se z názvu jako `-f` stal přepínač `pingu`. `ping` také dostává `--` před hostitelem.

## 2026.12.006

- **Opraveno: výsledek pingu se zahodil, kdykoli SSH fungovalo.** Část přes SSH přepsala `availability.log` prázdným řetězcem, takže se do souboru zapisovaly jen stroje, na které se nešlo přes SSH, a obnovený stroj nikdy nedostal `STATUS: UP` (na živé instanci soubor uváděl 8 strojů a žádné `STATUS: UP`).
- **Žádné názvy zařízení v kódu:** natvrdo zapsané vyloučení strojů je pryč; `exclude` v `/etc/sentinel/overhealth.conf` nebo `-x REGEX` (kód nově sbírá všechno, co mu neřeknete přeskočit).
- **SSH nabízí jen vlastní klíč** (`IdentitiesOnly`, `IdentityAgent=none`): konec „Too many authentication failures" a neúspěšných přihlášení způsobených klíči z ssh-agenta.
- **Návratový kód:** `1`, když se nepodařilo sebrat žádný stroj, `2`, když běh nemůže začít (chybí klíč, nejsou stroje); býval vždy `0`, takže systemd ukazoval rozbitý sběr jako úspěch.
- **Home Assistant odstraněn** (četl dlouhodobý token z konfigurace Sentinelu, což Sentinel už nepovoluje); `homeassistant.log` se už nezapisuje.
- Komentář za adresou v souboru hosts už nevadí; soubor nastavení, `-H`, `--config`; testy 5 → 22.

## 2026.12.005

- SSH na sbírané stroje odmítne změněný klíč hostitele (`StrictHostKeyChecking=accept-new` místo `no`, které se připojilo i tak — tedy i k podvrženému stroji). Nový stroj se uloží při prvním spojení.

## 2026.12.004

- Komentáře a testy anglicky; jedno README, které odpovídá kódu (staré popisovalo konfiguraci a závislosti, které neexistují).
