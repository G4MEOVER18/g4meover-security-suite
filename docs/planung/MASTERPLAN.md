# G4MEOVER Security – gemeinsamer Entwicklungsplan

Stand: 02.12.2026 · Arbeitsgrundlage, keine Freigabe eines Releases.

## Drei eigenständige Produktlinien

- Pentest Cockpit: bestehende Anwendung erhalten, Stabilität und autorisierte Laborgrenzen verbessern.
- Security Suite: defensive Prüfungen, Evidenz und Systemzustand weiterentwickeln.
- Security Platform: neues gemeinsames Produkt; keine blinde Zusammenführung der GUI-Anwendungen. Eigenständiges Repository noch ausstehend.

![Produktlinien](diagramme/produktlinien.svg)

## Verbindliche Regeln

1. Jede Änderung erhält eine Aufgaben-ID, nachvollziehbare Abnahmekriterien, Tests, Dokumentation und einen Rückweg.
2. Änderungen werden über Branches und Pull Requests geprüft. Keine Freigabe bei fehlgeschlagenen Pflichtprüfungen.
3. Nur geprüfte, versionierte Komponenten mit Herkunftsnachweis und passender Lizenz werden migriert.
4. Bestehende API-Konfiguration unverändert lassen. Lokaler Einsatz ersetzt keine Zugriffskontrolle; keine Internetfreigabe.
5. Keine pauschalen Ausnahmen oder automatische Abschaltung des Host-Schutzes. Laborbereitschaft über schreibgeschützte Prüfungen und isolierte Umgebungen.
6. CI nutzt synthetische Daten und lokale Testprozesse, keine aktiven Sicherheitswerkzeuge.
7. Dokumentation in Schweizer Hochdeutsch, UTF-8, ä/ö/ü und ss. Private Systemdaten, Schlüssel und echte Befunde gehören nicht ins öffentliche Git.

## Meilensteine

| ID | Ziel | Abnahme |
|---|---|---|
| M01 | Wartungsgrundlage | Syntax und Regressionstests erfolgreich, Windows-GUI-Prüfung und dokumentierte Grenzen |
| M02 | Gemeinsamer Datenvertrag | Projekttrennung, Evidenz, Herkunft, sichere Exporte, Migrationstests |
| M03 | Bedienoberfläche | Übersicht, Projektwahl, Inventar, Befunde, nachvollziehbare Statusmeldungen |
| M04 | Defensive Modulparität | ausgewählte schreibgeschützte Prüfungen mit Fixtures und Vergleichsberichten |
| M05 | Laborbereitschaft | ein geführter Kompatibilitätscheck, keine unbemerkten Systemänderungen |
| M06 | Releasequalität | reproduzierbarer Build, Installationsprüfung, SBOM, dokumentierte Freigabe |

Meilensteine sind als Arbeitsziele definiert, nicht als zugesagte Termine. Native GitHub-Meilensteine müssen mit einem berechtigten Client angelegt werden.

## Migrationsverfahren

Bestandsaufnahme → Schnittstellenvertrag → isolierter Adapter → Vergleich mit synthetischen Referenzdaten → Abnahme → versionierte Integration. Altprodukte bleiben bis zu einer ausdrücklichen Ablösungsentscheidung verfügbar.

## Freigabe

Die Verantwortung für Funktionsparität und Freigabe liegt bei der jeweiligen Produktlinie. Ein grüner CI-Status ersetzt keinen Windows-Laufzeittest. Der neue gemeinsame Core bleibt zunächst Bestandteil des neuen Produkts.

## Verweise

- [Cockpit](https://github.com/G4MEOVER18/g4meover-pentest-cockpit)
- [Suite](https://github.com/G4MEOVER18/g4meover-security-suite)
- [Meilenstein-Definitionen](meilensteine.json)
- [Wartungsstand](../maintenance/2026-12-stability.md)
