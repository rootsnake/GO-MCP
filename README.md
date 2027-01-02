# GO-MCP Resources

> **Estado:** MVP em desenvolvimento. Algumas funcionalidades descritas como «em homologação ou em avaliação, podem ainda não estar integradas no servidor MCP.

Servidor MCP em Go para disponibilizar ferramentas controladas de diagnóstico e operações de infraestrutura, com foco em stacks Docker Compose em host Windows. A arquitetura inclui um bridge HTTP no host para permitir que o servidor MCP — mesmo quando executado num containercd — invoque capacidades locais de forma explícita.

[![Go](https://img.shields.io/badge/Go-1.23%2B-00ADD8?style=flat&logo=go)](https://go.dev/)
[![MCP](https://img.shields.io/badge/Protocolo-MCP-4B6F44?style=flat)](https://modelcontextprotocol.io/)
[![Plataforma](https://img.shields.io/badge/Plataforma-Windows%20%7C%20Docker-0078D6?style=flat&logo=windows)](https://www.docker.com/)

## Índice

- [Objetivo](#objetivo)
- [Arquitetura](#arquitetura)
- [Funcionalidades](#funcionalidades)
- [Configuração e execução do bridge](#configuração-e-execução-do-bridge)
- [Segurança e limitações](#segurança-e-limitações)
- [Desenvolvimento e testes](#desenvolvimento-e-testes)
- [Estrutura do repositório](#estrutura-do-repositório)
- [Roadmap](#roadmap)
- [Licença](#licença)

## Objetivo

Permitir que um cliente ou agente compatível com MCP consulte o estado de stacks Docker e, quando solicitado explicitamente, execute operações predefinidas no host Windows. A arquitetura separa o cliente MCP, o servidor Go, o bridge local e os scripts de automação.

O MCP Inspector é uma ferramenta de desenvolvimento para ligar ao servidor, inspecionar as ferramentas disponíveis e testar chamadas. Não é, por si só, o servidor MCP nem um agente de IA. Um cliente como o Cursor pode servir de interface; o modelo utilizado depende da configuração desse cliente.

## Arquitetura

O fluxo principal é o seguinte:

```text
Cliente/agente MCP (por exemplo, Cursor)
                 │
                 │ MCP / JSON-RPC
                 ▼
        Servidor MCP em Go
        (cmd/mcp-server)
                 │
                 │ HTTP para DOCKER_BRIDGE_URL
                 ▼
        Bridge HTTP no host Windows
        (cmd/docker-bridge, porta 8787)
                 │
                 ├── GET  /          Painel Stack Control
                 ├── GET  /health    Verificação de saúde
                 ├── POST /docker    Operações Docker Compose
                 ├── POST /diag      Diagnósticos (em integração)
                 ├── POST /report    Consolidação de relatórios (em integração)
                 ├── POST /net       Operações de rede (em integração)
                 └── Docker Engine / Docker Compose

Browser ── http://127.0.0.1:8787/ ── Bridge (acesso direto, sem passar pelo MCP)

MCP Inspector ── ferramenta de desenvolvimento para testar o servidor MCP
```

### Componentes

1. **Servidor MCP em Go** (`cmd/mcp-server`): disponibiliza ferramentas MCP e encaminha pedidos ao bridge.
2. **Bridge HTTP para Windows** (`cmd/docker-bridge`): processo executado no host. Por omissão, escuta em `127.0.0.1:8787`. O painel é servido em `GET /`; também estão documentados `GET /health` e `POST /docker`. Os restantes endpoints indicados no diagrama dependem da integração/configuração correspondente.
3. **MCP Inspector** (`debug/inspector/docker-compose.yml`): interface de inspeção e teste durante o desenvolvimento. O mapeamento documentado utiliza as portas `6274` (interface) e `6277` (proxy).
4. **Scripts locais** (`scripts/automation/` e `scripts/python/`): implementam operações específicas em PowerShell e Python.
5. **Docker Engine**: fornece o estado e permite as operações sobre as stacks Compose no host.

O bridge usa `SCRIPT_PATH` para indicar o script PowerShell a executar. O valor por omissão documentado é `C:\GO-MCP\scripts\automation\ListenDocker.ps1`. `BASE_DIR` define a localização dos scripts; `DIAG_DIR`, a localização de saída de JSONs e relatórios; e `PYTHON_BIN`, o executável Python. Consulte o código e a configuração do ambiente para confirmar os valores e opções disponíveis na versão instalada.

## Funcionalidades

### Docker Compose

O script `scripts/automation/ListenDocker.ps1` suporta as ações `list`, `status`, `up` e `down`, conforme documentado pelo projeto. O inventário procura ficheiros Compose, recolhe serviços e portas declaradas e tenta associar contentores às stacks.

As ações `up` e `down` alteram o estado do sistema. Utilize-as apenas em stacks autorizadas e após confirmar o nome da stack pretendida.

A ferramenta `run_ps1` aceita apenas o nome de um ficheiro `.ps1` localizado diretamente na pasta de scripts configurada. O `ListenDocker.ps1` encontra-se em `scripts/automation/` e é invocado pelo bridge através de um caminho absoluto; não é chamado por essa ferramenta.

### Painel Stack Control

O bridge serve em `GET /` uma página incorporada no binário. O painel lista as stacks e comunica com o mesmo endpoint `POST /docker` utilizado pelo bridge.

- **Atualizar** e **Estado** correspondem a operações de leitura (`list` e `status`).
- **Ligar** e **Desligar** pedem o nome da stack antes de executar `up` ou `down`.
- O painel não tem autenticação; nessa etapa em testes ainda.

Para iniciar o bridge a partir da raiz do projeto:

```powershell
go run ./cmd/docker-bridge
```

Por omissão, o painel fica disponível em <http://127.0.0.1:8787/>. A variável `LISTEN_ADDR` permite alterar o endereço de escuta e `SCRIPT_PATH` permite alterar o script utilizado.

O endpoint `POST /docker` aceita um corpo máximo de 16 KB e rejeita campos JSON desconhecidos. As ações válidas são `list`, `status`, `up` e `down`. O timeout do script é de 120 segundos. Se o script devolver JSON e terminar com erro, o bridge responde com HTTP 500 e inclui esse JSON na resposta.

### Health check Python

O script `scripts/python/health_check.py` devolve JSON estruturado e verifica condições básicas do processo Python:

- acesso ao diretório de trabalho atual;
- capacidade de criar um ficheiro temporário;
- espaço livre em disco, com limite configurável;
- metadados do ambiente, como hostname, sistema operativo e versão do Python;
- estado agregado (`healthy`, `degraded` ou `unhealthy`) e resumo das verificações.

Esta verificação avalia o ambiente onde o processo Python é executado. Não representa, por si só, um health check dos containers, das aplicações ou do Docker daemon.

Exemplos de execução:

```powershell
python scripts/python/health_check.py --tag local-check
python scripts/python/health_check.py --tag local-check --min-free-mb 1024
```

A saída JSON é escrita em `stdout` para consumo pela ferramenta `run_python`. O bridge Docker não executa este script. O código de saída é zero quando não há erros; um aviso de pouco espaço livre produz o estado `degraded`, sem falha de execução.

### Descoberta de rede com Nmap

O script `scripts/python/nmap_scan.py` está presente no repositório, mas ainda não existe uma ferramenta MCP dedicada. Atualmente, pode ser chamado através de `run_python`, se essa ferramenta estiver disponível e configurada.

O script distingue duas operações:

- `em andamento`: Idéia é evoluir o nmap para diversos caminhos da rede

- `discover`: consulta rotas privadas conhecidas pelo sistema e apresenta sugestões; não inicia scans.
- `scan`: recebe um IPv4, CIDR ou intervalo IPv4 explícito, exige confirmação de autorização e executa descoberta de hosts (`nmap -sn`), sem scan de portas.

A rede `192.168.200.0/24` é apenas uma sugestão inicial para o ambiente do utilizador; não constitui autorização automática. Também podem ser indicados alvos como `/29` ou um endereço `/32`, respeitando o limite configurado por execução. As rotas encontradas não garantem visibilidade de todas as VLANs da organização nem autorização para as analisar.

O Nmap tem de estar instalado e acessível no `PATH` do ambiente onde o script Python é executado. A descoberta pode não detetar equipamentos offline ou que bloqueiem os probes.

### Análise de rede com TShark

- `em andamento`: Será possível ter visibilidade da interface em tempo real.

O script `scripts/python/tshark_analyze.py` permite listar interfaces (`interfaces`) e realizar uma captura ao vivo (`capture`) com interface selecionada, duração limitada a um máximo de 60 segundos e filtro explícito.

O relatório JSON inclui metadados — protocolos, pares de IP/porta e DNS visível — sem incluir payload. Ainda não existe uma ferramenta MCP dedicada. A integração no servidor, incluindo o acesso do contentor às interfaces de rede do host, permanece por definir. O acesso do contentor às interfaces do host não é automático.

Uma captura pode conter dados sensíveis. Capture apenas em interfaces e redes próprias ou para as quais tenha autorização explícita.

## Segurança e limitações

- Não exponha o bridge HTTP à Internet. O endereço predefinido é `127.0.0.1:8787` e o painel não tem autenticação.
- O bridge limita o corpo de `POST /docker` a 16 KB e aceita apenas os campos `action`, `stack` e `force`.
- Mantenha as operações como ações predefinidas e com argumentos validados. Não transforme o bridge num mecanismo de execução arbitrária de comandos.
- Distinga operações de leitura (`list`, `status` e descoberta) de operações que alteram o estado (`up` e `down`). Peça confirmação explícita antes de executar ações com efeitos.
- Para scans de rede, exija um alvo explícito, autorização, limites de âmbito e timeout. Encontrar uma rota não concede autorização para a analisar.
- Evite recolher ou devolver segredos, o conteúdo completo de variáveis de ambiente ou payloads de rede sem necessidade.
- Antes de criar um commit, reveja os ficheiros staged para evitar publicar credenciais, configurações locais ou capturas de tráfego.

## Desenvolvimento e testes

A partir da raiz do repositório, valide o código Go com:

```powershell
go vet ./...
go test ./...
```

Os scripts de diagnóstico e de rede podem depender de ferramentas externas e do ambiente Windows. Sempre que possível, os testes automatizados devem usar saídas simuladas e não exigir operações reais sobre stacks ou redes.

## Estrutura do repositório

```text
.
├── cmd/
│   ├── mcp-server/
│   └── docker-bridge/              # Bridge HTTP e painel
├── debug/
│   └── inspector/
│       └── docker-compose.yml      # MCP Inspector
└── scripts/
    ├── automation/
    │   ├── ListenDocker.ps1
    │   ├── support_diagnostic.ps1  # Em homologação
    │   ├── security_diagnostic.ps1 # Em homologação
    │   ├── system_errors.ps1       # Em homologação
    │   └── security_events.ps1     # Em homologação
    └── python/
        ├── health_check.py
        ├── nmap_scan.py            # Em homologação
        ├── tshark_analyze.py       # Em homologação
        └── report_generator.py     # Em homologação
```

## Roadmap

Itens em avaliação para evolução do projeto:

1. Integrar o health check numa ferramenta MCP própria. Atualmente, só é executado através de `run_python`.
2. Uniformizar o formato JSON e os códigos de saída dos scripts.
3. Expor a descoberta Nmap através de ferramentas MCP dedicadas.
4. Separar no MCP a descoberta de rotas da descoberta de hosts autorizada.
5. Acrescentar consulta de leitura aos logs dos contentores.
6. Expor o TShark através do MCP após definir interfaces e permissões.
7. Correlacionar portas declaradas no Compose, portas observadas e evidências disponíveis.
8. Produzir achados com evidência, gravidade, recomendação e incerteza, sem afirmar vulnerabilidades que não tenham sido verificadas.
9. Acrescentar testes automatizados com saídas simuladas, sem exigir scans reais.
10. Documentar a instalação, a configuração e uma demonstração ponta a ponta.
11. Inserir agente para conversar com o MCP, Web UI em andamento.
12. Camada de autenticação
13. Ideia de tool calling como no nmap
14. Agente Web UI para exibição de cards.
15. Personas com suas autorizações
16. Execução de pentest
17. Criação de perfis para execução.
18. Card com informação limpa
19. Criar sistema evals anti-regressão.
20. 

## Licença

# Copyright(C) 2026 System99 Development Team.