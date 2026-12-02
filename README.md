# GO-MCP Resources

> **Estado:** MVP em desenvolvimento. As funcionalidades descritas como “em evolução” ou “planeadas” ainda podem não estar integradas no servidor MCP.

Servidor MCP em Go para disponibilizar ferramentas controladas de diagnóstico e operações de infraestrutura, com foco em stacks Docker Compose num host Windows. O projeto usa um bridge HTTP no host para permitir que o servidor MCP — incluindo quando executado num container — invoque capacidades locais de forma explícita.

[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?style=flat&logo=go)](https://go.dev/)
[![MCP](https://img.shields.io/badge/Protocol-MCP-4B6F44?style=flat)](https://modelcontextprotocol.io/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Docker-0078D6?style=flat&logo=windows)](https://www.docker.com/)

## Objetivo

Permitir que um cliente/agente compatível com MCP consulte o estado de stacks Docker e, quando explicitamente solicitado, execute operações predefinidas no host Windows. A arquitetura separa o cliente MCP, o servidor Go, o bridge local e os scripts de automação.

O MCP Inspector é uma ferramenta de desenvolvimento para ligar-se ao servidor, inspecionar as ferramentas e testar chamadas. Não é o servidor MCP nem o agente de IA. Um cliente como Cursor pode atuar como interface/agente; o modelo utilizado depende da configuração desse cliente.

## Arquitetura

De acordo com a estrutura atual documentada do projeto, os componentes são:
Servidor MCP em Go (cmd/mcp-server): disponibiliza ferramentas MCP e encaminha pedidos ao bridge.
MCP Inspector em container (debug/inspector/docker-compose.yml): interface de inspeção e teste durante o desenvolvimento. O mapeamento documentado usa as portas 6274 (interface) e 6277 (proxy).
Bridge HTTP para Windows (cmd/docker-bridge): processo no host, por omissão em 127.0.0.1:8787 (LISTEN_ADDR). Expõe o painel em GET /, GET /health, POST /docker, POST /diag, POST /report e POST /net. Usa SCRIPT_PATH (omissão C:\GO-MCP\scripts\automation\ListenDocker.ps1), BASE_DIR (diretório dos scripts, configurável para a raiz/subpastas do GO-MCP), DIAG_DIR (diretório de saída dos JSONs e relatórios) e PYTHON_BIN.

Scripts locais (na raiz do projeto ou organizados em scripts/automation/ e scripts/python/ conforme BASE_DIR): implementam operações específicas em PowerShell e Python.

Docker Engine: fornece o estado e as operações das stacks Compose no host.

Cliente/agente MCP (por exemplo, Cursor)
                 │
                 │ MCP / JSON-RPC
                 ▼
        Servidor MCP Go (container)
                 │
                 │ HTTP para DOCKER_BRIDGE_URL
                 ▼
      docker-bridge.exe (Windows host, 127.0.0.1:8787)
          ├── GET /          painel Stack Control + Diagnóstico + Rede
          ├── GET /health    verificação de saúde do bridge
          ├── POST /docker   → ListenDocker.ps1
          ├── POST /diag     → support / security / system_events / security_events (.ps1)
          ├── POST /report   → report_generator.py (consolida JSONs em .md)
          ├── POST /net      → nmap_scan.py / tshark_analyze.py
          └── Docker Engine / Docker Compose

Browser ── http://127.0.0.1:8787/ ── mesmo bridge, sem passar pelo MCP

MCP Inspector ── usado em desenvolvimento para testar o servidor MCP

De acordo com a estrutura atual documentada do projeto, os componentes são:

1. **Servidor MCP em Go** (`cmd/mcp-server`): disponibiliza ferramentas MCP e encaminha pedidos ao bridge.
2. **MCP Inspector em container** (`debug/inspector/docker-compose.yml`): interface de inspeção e teste durante o desenvolvimento. O mapeamento documentado usa as portas `6274` (interface) e `6277` (proxy).
3. **Bridge HTTP para Windows** (`cmd/docker-bridge`): processo no host, por omissão em `127.0.0.1:8787`. Expõe o painel em `GET /`, `GET /health` e `POST /docker`. O script chamado é `SCRIPT_PATH`, com omissão `C:\GO-MCP\scripts\automation\ListenDocker.ps1`.
4. **Scripts locais** (`scripts/automation/` e `scripts/python/`): implementam operações específicas em PowerShell e Python. Nmap e TShark já têm scripts no repositório; ainda não são ferramentas MCP próprias.
5. **Docker Engine**: fornece o estado e as operações das stacks Compose no host.


MCP Inspector ── usado em desenvolvimento para testar o servidor MCP
```

## Funcionalidades

### Docker Compose — disponível no fluxo atual

O script `scripts/automation/ListenDocker.ps1` documentado pelo projeto suporta as ações `list`, `status`, `up` e `down`. O inventário procura ficheiros Compose, recolhe serviços e portas declaradas e tenta associar containers às stacks. As ações de alteração devem ser usadas de forma explícita e apenas em stacks autorizadas.

`run_ps1` só aceita o nome de um `.ps1` diretamente na pasta de scripts configurada. O `ListenDocker.ps1` vive em `scripts/automation/` e é chamado pelo bridge com caminho absoluto, não por essa ferramenta.

### Painel Stack Control — no bridge

O bridge serve em `GET /` uma página embutida no binário. Ela lista as stacks e chama o mesmo `POST /docker`.

- **Atualizar** e **Estado** são leitura (`list` e `status`).
- **Ligar** e **Desligar** pedem para escrever o nome da stack antes de `up` ou `down`.
- Não há autenticação. O painel deve ficar em `127.0.0.1`.

```powershell
go run ./cmd/docker-bridge
```

Depois abrir `http://127.0.0.1:8787/`. `LISTEN_ADDR` muda o endereço. `SCRIPT_PATH` muda o script.

O `POST /docker` aceita no máximo 16 KB e rejeita campos JSON desconhecidos. Ações válidas: `list`, `status`, `up`, `down`. Se o script devolver JSON e terminar com erro, a resposta HTTP é 500 com esse JSON. Timeout do script: 120 s.

### Health check Python — primeira melhoria

O script `scripts/python/health_check.py` foi evoluído para devolver JSON estruturado e verificar condições básicas do processo Python:

- acesso ao diretório de trabalho atual;
- capacidade de criar um ficheiro temporário;
- espaço livre no disco, com limite configurável;
- metadados do ambiente, como hostname, sistema operativo e versão do Python;
- estado agregado (`healthy`, `degraded` ou `unhealthy`) e resumo das verificações.

Esta verificação avalia o ambiente onde o processo Python corre. Não representa, por si só, um health check dos containers, das aplicações ou do Docker daemon.

Exemplo de execução:

```powershell
python scripts/python/health_check.py --tag local-check
python scripts/python/health_check.py --tag local-check --min-free-mb 1024
```

A saída JSON vai para `stdout`, para a ferramenta `run_python` a consumir. O bridge Docker não executa este script. O código de saída é zero para resultados sem erro; avisos de espaço baixo produzem estado `degraded` sem falha de execução.

### Descoberta de rede com Nmap — script presente, ainda sem ferramenta MCP

O script `scripts/python/nmap_scan.py` já está no repositório. Ainda não há ferramenta MCP dedicada; um cliente pode chamá-lo por `run_python`. O desenho separa:

- `discover`: consulta rotas privadas conhecidas pelo sistema e apresenta sugestões; não inicia scans;
- `scan`: recebe um IPv4, CIDR ou intervalo IPv4 explícito, requer confirmação de autorização e executa descoberta de hosts (`nmap -sn`), sem scan de portas.

A rede `192.168.200.0/24` é uma sugestão inicial para o ambiente do utilizador, não uma autorização automática. Também podem ser usados alvos como `/29` ou um endereço `/32`, respeitando o limite configurado por execução. Redes encontradas nas rotas não implicam que todas as VLANs da organização estejam visíveis ou autorizadas.

O Nmap tem de estar instalado e acessível no `PATH` do ambiente onde o script Python é executado. A descoberta de hosts pode não detetar equipamentos que estejam offline ou bloqueiem probes.

### TShark — script presente, ainda sem ferramenta MCP

`scripts/python/tshark_analyze.py` lista interfaces (`interfaces`) e faz uma captura ao vivo (`capture`) com interface selecionada, duração limitada (máximo 60 s) e filtro explícito. O relatório JSON traz metadados — protocolos, pares de IP/porta e DNS visível — sem payload. Ainda não há ferramenta MCP dedicada; a chamada possível hoje é `run_python`. A integração no servidor, incluindo o acesso do container às interfaces do host, continua em aberto.

A captura pode conter dados sensíveis. Deve limitar-se a interfaces e redes próprias ou autorizadas. O acesso de um container às interfaces do host não é automático.

## Segurança e limites

- Não exponhas o bridge HTTP à Internet. O padrão é `127.0.0.1:8787`. O painel não tem autenticação.
- O bridge limita o corpo do `POST /docker` a 16 KB e só aceita `action`, `stack` e `force`.
- Mantém os scripts como operações predefinidas com argumentos validados; não transformes o bridge numa execução arbitrária de comandos.
- Separa ferramentas de leitura (`list`, `status`, descoberta) de operações que alteram o estado (`up`, `down`). O cliente/agente deve pedir confirmação antes de executar ações com efeitos.
- Em scans de rede, exige alvo explícito, confirmação de autorização, limites de escopo e timeout. A descoberta de uma rota não concede autorização para a analisar.
- Não recolhas nem devolvas segredos, variáveis de ambiente completas ou payloads de rede sem necessidade.
- Revê os ficheiros staged antes do commit para evitar publicar credenciais, configurações locais ou capturas de tráfego.

## Desenvolvimento e testes

O servidor GO pode ser validado com:

```powershell
go vet ./...
go test ./...

```

## Roadmap em avaliação

1. Ligar o health check a uma ferramenta MCP própria. Hoje ele só corre via `run_python`.
2. Uniformizar o formato JSON e os códigos de saída dos scripts.
3. Expor a descoberta Nmap como ferramentas MCP. O script `nmap_scan.py` já existe.
4. Separar no MCP a descoberta de rotas da descoberta de hosts autorizada.
5. Acrescentar consulta read-only de logs de containers.
6. Expor o TShark como ferramenta MCP, depois de definir interface e permissões. O script `tshark_analyze.py` já existe.
7. Correlacionar portas declaradas no Compose, portas observadas e evidências disponíveis.
8. Gerar achados com evidência, gravidade, recomendação e incerteza — sem afirmar vulnerabilidades não verificadas.
9. Acrescentar testes automatizados com saídas simuladas; testes não devem exigir scans reais.
10. Documentar a instalação, configuração e uma demonstração ponta a ponta.

## Estrutura de diretórios

```text
.
├── cmd/
│   ├── mcp-server/
│   └── docker-bridge/          # / , /health e /docker, com o painel
├── debug/
│   └── inspector/
│       └── docker-compose.yml
└── scripts/
    ├── automation
    │   ├── ListenDocker.ps1
    │   ├── support_diagnostic.ps1      # em homologação
    │   ├── security_diagnostic.ps1     # em homologação
    │   ├── system_errors.ps1           # em homologação
    │   └── security_events.ps1         # em homologação
    └── python/
        ├── health_check.py
        ├── nmap_scan.py                # em homologação
        ├── tshark_analyze.py           # em homologação
        └── report_generator.py         # em homologação
```

## Licença

Em andamento
