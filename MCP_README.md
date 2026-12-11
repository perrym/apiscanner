# MCP-modus in APIScan

## Starten

Geef de volledige MCP-endpoint-URL op, inclusief bijvoorbeeld `/mcp`:

```powershell
python apiscan.py --mcp --url https://jouw-server.example/mcp --flow none
```

Met authenticatie:

```powershell
python apiscan.py --mcp --url https://jouw-server.example/mcp --flow token --token "JOUW_TOKEN"
```

De bestaande authenticatieflows, API-key, mTLS, proxy, timeout, TLS-instelling en headers-file blijven beschikbaar. Een anonieme probe gebruikt een aparte client zonder tokens, cookies, API-key, clientcertificaat of netrc-credentials. Bij mTLS kan deze probe daardoor niet verbinden; dat wordt als onbeslist geregistreerd.

In de GUI staat bij Target URL de keuze **MCP HTTP (--mcp)**. Vul de MCP-endpoint-URL in. In deze modus worden Swagger, crawling en REST-modulekeuzes uit de opdracht weggelaten.

## Wat deze versie uitvoert

- MCP-initialisatie, protocolonderhandeling en initialized-notificatie.
- Discovery van geadverteerde tools, resources, resourcetemplates en prompts, met paginering.
- Validatie van tool-JSON-Schema's en de structuur van resource-, template- en promptmetadata.
- Een normale ping en een ping met een onbekende Origin; waarneembare CORS-headers worden gecontroleerd op een toegestane test-Origin.
- Discovery zonder authenticatie en met een ongeldige bearer-token.
- JSON- en SSE-responses, MCP-resultaatstructuren, begrensde responsegrootte, timeouts en aantal discoverypagina's.

Publieke discovery wordt als informatieve observatie beschreven. Dit bewijst geen onbevoegde tooltoegang. Token-audience, signatures, gebruikersisolatie, resource-inhoud en businessrechten worden niet door deze discoverychecks bewezen.

## Expliciet resources lezen en prompts ophalen

Standaard voert APIScan geen `resources/read` of `prompts/get` uit. Je kunt geselecteerde resources en prompts expliciet opgeven in een JSON-bestand:

```json
[
  {"type": "resource", "uri": "file://example/report"},
  {"type": "prompt", "name": "summary", "arguments": {"topic": "test"}}
]
```

```powershell
python apiscan.py --mcp --url https://jouw-server.example/mcp --mcp-reads-file .\mcp_reads.json
```

Selecties moeten overeenkomen met de ontdekte resource-URI's en promptnamen. Promptargumenten worden gecontroleerd tegen de argumentdefinities uit `prompts/list`. Maximaal 20 selecties en 64 KiB per bestand. De server voert de verzoeken uit; lees daarom alleen resources/prompts waarvoor je toestemming hebt. APIScan bewaart of rapporteert de teruggegeven inhoud en opgegeven promptargumenten niet, maar registreert wel dat een selectie is uitgevoerd en hoeveel contentitems/berichten zijn teruggekomen. MCP-servermetadata en eventuele neveneffecten van resources/prompts blijven onbetrouwbaar; de optie is daarom expliciet en standaard uitgeschakeld.

## Reikwijdte

Dit is een uitgebreide, niet-destructieve baseline-audit, geen garantie op volledige security-assurance van een MCP-server. Tooltoegang met verschillende gebruikers, OAuth-tokenvalidatie, backend-autorisatie, toolimplementaties, prompt-injection-impact en resource-neveneffecten vereisen een geautoriseerde testopstelling en handmatige controles. APIScan voert geen automatische tool-fuzzing of ongekozen toolcalls uit. Origin/CORS-resultaten zijn observaties van de geteste endpoint en bewijzen op zichzelf geen exploitbaarheid.

Ondersteunde protocolversies: `2025-11-25` (standaard), `2025-06-18` en `2025-03-26`. Gebruik zo nodig `--mcp-version 2025-06-18`. Een onondersteunde onderhandelde versie levert een onvolledige scan op. Deze versie ondersteunt Streamable HTTP; stdio, de oude HTTP+SSE-transportvorm, protocolrevisies uit 2026 en SSE-herverbinding worden expliciet buiten de scope vermeld.

Deze modus draait zelfstandig: geef geen `--swagger`, `--crawl` of `--api1` t/m `--api11` mee. REST-planopties worden afgewezen. Er worden geen bestaande REST-fuzzers automatisch op de MCP-endpoint losgelaten.

## Expliciete toolaanroepen

Standaard wordt geen `tools/call` uitgevoerd, ook niet als de server een tool als read-only omschrijft. Serverannotaties en beschrijvingen zijn onbetrouwbare metadata.

Een expliciete selectie kan in een JSON-bestand worden gegeven. Kies bestaande toolnamen en passende arguments uit `mcp_inventory.json`. Bijvoorbeeld, uitsluitend als de server daadwerkelijk een geschikte `echo`-tool heeft:

```json
[
  {"name": "echo", "arguments": {"text": "APIScan test"}}
]
```

```powershell
python apiscan.py --mcp --url https://jouw-server.example/mcp --mcp-calls-file .\mcp_calls.json
```

Alle selecties worden vooraf tegen de ontdekte JSON-schema's gevalideerd. Externe schema-references worden niet opgehaald. Maximaal 20 expliciete calls, maximaal 64 KiB voor het aanroepenbestand. De optie voert de geselecteerde acties werkelijk uit; kies acties en testgegevens die je op de doelserver wilt uitvoeren. Requests worden niet automatisch herhaald. Toolarguments en toolresultaten worden niet in de rapporten opgeslagen; een teruggegeven toolfout wordt als observatie beschreven. Een geslaagde call bewijst geen correcte businessrechten of afwezigheid van SSRF.

De schema-validator `jsonschema>=4.18.0` staat in requirements.txt en is alleen nodig voor expliciete toolaanroepen.

## Resultaten

- `mcp_inventory.json`: servermetadata, capabilities en ontdekte definities.
- `log/coverage_mcp.json`: uitvoering, checks en scopebeperkingen.
- `log/telemetry_mcp.json`: protocol-, discovery- en uitvoeringsproblemen.
- `log/scan_modules.json`: MCP als geselecteerde module.
- `api_mcp_report.html` en `module_reports.html`: MCP-modulebevindingen.
- `review.html` en `combined_report.html`: bevindingen en uitvoeringscoverage.
- `all_audit_findings.json`: export inclusief MCP-coverage, diagnostiek en modulekeuze.

Inventarisdata blijft onbetrouwbare serverdata en wordt niet als scannerinstructie uitgevoerd. Credentials en MCP-sessie-IDs worden niet als bevindingen opgeslagen.

Exitcode 0 betekent dat de geselecteerde controles zijn afgerond, ook als er bevindingen zijn. Exitcode 2 betekent een onvolledige scan of configuratiefout. Een voltooide discovery is geen volledige MCP-securityaudit. Geautomatiseerde SSRF/command-injection-tests, tests met twee gebruikers, AI-prompt-injection-tests en stdio zijn vervolgstappen.

## Specificatie en validatie

Implementatie gebaseerd op de officiële [MCP lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle), [Streamable HTTP transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports), [tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) en [security best practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices).

Gerichte MCP-tests: `python -m pytest tests/test_mcp_audit.py`. Deze testen onder andere opt-in gedrag, selectievalidatie, metadata- en antwoordstructuren, CORS-observaties en dataminimalisatie voor resources en prompts.
