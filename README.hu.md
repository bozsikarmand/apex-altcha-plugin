# ALTCHA proof-of-work elem-plugin Oracle APEX-hez

[English version](README.md)

Oldalelem-plugin, amely a bejelentkező, regisztrációs és kapcsolatfelvételi űrlapokat automatikus beküldések ellen védi, külső CAPTCHA-szolgáltatás nélkül. A böngésző egy kis SHA-256 feladványt old meg, amelyet az adatbázis adott ki és írt alá. Beküldéskor az elem validációja négy dolgot ellenőriz: a munkabizonyítékot, a HMAC-aláírást, a lejáratot és az egyszeri felhasználást.

![Bejelentkező oldal az ellenőrző elemmel](docs/login-demo.png)

- **Nincs külső szolgáltatás:** nincs süti, nincs követés, nincs képes feladvány. Semmi nem hagyja el az APEX-példányt.
- **Nincs extra jogosultság:** a kriptográfia `STANDARD_HASH`-t és `UTL_RAW`-t használ, a parsing sémának nem kell `DBMS_CRYPTO`-jog.
- **Akadálymentes:** a widget billentyűzettel kezelhető jelölőnégyzet, élő státuszszöveggel. Alapból oldalbetöltéskor megoldja a feladványt, így a felhasználók többsége csak az „Ellenőrizve” feliratot látja.
- **Fordítható:** minden szöveg alkalmazás-szövegüzenet; a magyar fordítás mellékelve.
- **Payload-formátum:** az elem értéke az [ALTCHA](https://altcha.org) v1 payload-formátumát követi (base64 JSON). A böngészőoldali kód kis, önálló implementáció, nem az ALTCHA widget. A projekt nem kapcsolódik az ALTCHA-hoz.

## Működés

1. **Kibocsátás:** oldalbetöltéskor a widget meghívja a plugin AJAX-callbackjét. Az adatbázis választ egy véletlen `n ≤ max` számot és egy lejárati idővel ellátott sót (`…?expires=<unix idő>`), majd kiszámolja a `challenge = SHA-256(só ‖ n)` és a `signature = HMAC-SHA256(challenge, titok)` értéket. Mindent elküld, kivéve `n`-et.
2. **Megoldás:** a böngésző sorra próbálja a `0, 1, 2, …` értékeket, amíg `SHA-256(só ‖ i) = challenge` nem teljesül. A keresés Web Workerben fut; ha az oldal Content Security Policyje tiltja a `blob:` workert, rövid szeletekben a fő szálon fut.
3. **Ellenőrzés:** az eredmény az elembe kerül. A validációs callback újraszámolja a hash-t és az aláírást, ellenőrzi a lejáratot, és bekapcsolt replay-védelemnél felírja az aláírást az `ALTCHA_USED` táblába. Ugyanazt a megoldást másodszor már elutasítja.

Sikertelen validáció után a régi érték nem jelenik meg újra, és a widget minden beküldés után új challenge-et kér. Ez az oldal-újratöltés nélküli beküldésre is vonatkozik, amikor az APEX a hibákat az oldalon belül jeleníti meg.

## Követelmények

- **Oracle APEX:** 24.2 vagy újabb (26.2-n tesztelve).
- **Oracle Database:** 19c vagy újabb (23ai Free-n tesztelve).

## Telepítés

1. **A plugin importálása:** az alkalmazásban a Shared Components > Plug-ins > Import menüben importáld a [`plugin/item_type_plugin_dev_armands_altcha.sql`](plugin/item_type_plugin_dev_armands_altcha.sql) fájlt.
   **APEXlang-forrás esetén:** ha az alkalmazást APEXlang split exportként tárolod (APEX 26.2), ehelyett a [`plugin/apexlang/altchaProofOfWork/`](plugin/apexlang/altchaProofOfWork) mappát másold a `shared-components/plugins/item/` alá. Utána vedd fel a komponensbeállítást a `shared-components/component-settings.apx`-be:

   ```
   componentSetting (
       type: item
       name: plugin/altchaProofOfWork
       settings {
           hmacSecretPlSqlExpression: my_secrets_pkg.get('ALTCHA')
       }
   )
   ```

   Az oldalelem típusa ekkor `type: plugin/altchaProofOfWork`.
2. **A replay-tábla létrehozása:** futtasd az [`install/altcha_used.sql`](install/altcha_used.sql) szkriptet a parsing sémában. Ez ajánlott; a fájlban egy bekapcsolható napi takarító job is van.
3. **A titok beállítása:** a Shared Components > Component Settings > ALTCHA Proof-of-Work alatt adj meg egy **PL/SQL-kifejezést**, amely visszaadja a HMAC-titkot (legalább 16 karakter). Magát a titkot tartsd az alkalmazásexporton kívül, például így:

   ```sql
   -- a parsing sémában
   create table app_secrets (name varchar2(30) primary key, value varchar2(200) not null);
   insert into app_secrets values ('ALTCHA', dbms_random.string('x', 40));
   create or replace function altcha_secret return varchar2 is
     l_value app_secrets.value%type;
   begin
     select value into l_value from app_secrets where name = 'ALTCHA';
     return l_value;
   end;
   /
   -- a komponensbeállítás (PL/SQL-kifejezésben nem lehet alkérdés)
   altcha_secret
   ```

4. **Az elem felvétele:** hozz létre egy **ALTCHA Proof-of-Work** típusú oldalelemet az űrlapon, például a bejelentkező oldalon a gomb elé.
5. **Magyar szövegek (opcionális):** futtasd az `@install/messages_hu.sql <alkalmazásazonosító>` szkriptet, majd publikáld újra a lefordított alkalmazást.

## Attribútumok

| Hatókör | Attribútum | Alapérték | Jelentés |
|---|---|---|---|
| Alkalmazás | HMAC Secret (PL/SQL Expression) | – | A challenge-ek aláírása és ellenőrzése. Ha megváltozik, a folyamatban lévő challenge-ek érvénytelenné válnak. |
| Elem | Difficulty (Maximum Number) | 100000 | A keresés felső határa. A várható munka ennek a fele; laptopon, Chromiumban az alapérték néhány száz ezredmásodperc. A leglassabb támogatott eszközön is érdemes kipróbálni. |
| Elem | Challenge Expiry | 600 mp | Meddig érvényes egy challenge. |
| Elem | Solve on Page Load | Igen | Ha ki van kapcsolva, a felhasználó a négyzetre kattintva indítja el a munkát. |
| Elem | Replay Protection | Igen | Minden megoldást csak egyszer fogad el (kell hozzá az `ALTCHA_USED` tábla). |

A szövegüzenetek neveit és angol alapszövegeit az [angol README](README.md#text-messages) sorolja fel.

## Biztonsági megjegyzések

- **A munkabizonyíték korlátai:** a munkabizonyíték minden beküldés költségét megemeli, de nem választja szét az embert a géptől. Kellő számítási kapacitással egy elszánt támadó is meg tudja oldani a challenge-eket. Brute force ellen kombináld sebességkorlátozással, például az APEX beépített bejelentkezés-fékezésével.
- **Szerverhez kötés:** titok nélkül challenge nem hamisítható. A módosított só (például későbbi lejárat) elbukik a hash-ellenőrzésen, a saját készítésű challenge pedig az aláírás-ellenőrzésen.
- **Replay-védelem:** replay-tábla nélkül egy megoldás a lejáratáig újra felhasználható. Ha a replay-védelem be van kapcsolva, de a tábla hiányzik, a validáció minden beküldést elutasít, és az üzenet megnevezi a hiányzó táblát; nem engedi át őket.
- **Debug-napló:** a hiba oka (`WORK`, `SIGNATURE`, `EXPIRED`, `REPLAYED`, …) az APEX debug-naplóba kerül. A felhasználó csak az általános üzenetet látja.

## Fejlesztés

```
src/altcha_plugin.plsql   a plugin PL/SQL-kódja (render, ajax, validation callback)
src/altcha.js, altcha.css widget
scripts/build.py          legenerálja a plugin-fájlt és a tesztcsomagot
plugin/                   importálható plugin: SQL-export és APEXlang-mappa (generált, commitolva)
tests/run_tests.sql       29 PL/SQL-teszt: hash- és HMAC-vektorok, kibocsátás, megoldás, manipulálás, lejárat, replay
tests/solver.test.mjs     Node-tesztek a böngészőoldali megoldóhoz
```

```
python3 scripts/build.py
node --test tests/solver.test.mjs
sql user/jelszo@db @tests/run_tests.sql     # eldobható sémában; maga után takarít
```

A CI mindhárom lépést lefuttatja Oracle Database 23ai Free ellen, és azt is ellenőrzi, hogy a generált fájlok commitolva vannak-e.

## Licenc

MIT, lásd: [LICENSE](LICENSE).
