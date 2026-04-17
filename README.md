# Sistema de Seguranca

Plataforma de varredura autorizada de seguranca para sites e APIs, com crawler multi-page, scanner modular, logs em tempo real, relatorio em PDF e foco em traducao de risco tecnico para linguagem de negocio.

## Visao Geral

Este projeto nasceu como um MVP comercial para diagnostico de exposicao de seguranca em sistemas web. A evolucao atual ja inclui:

- interface web para iniciar varreduras por URL
- processamento assincrono em worker
- crawler com descoberta de paginas, formularios e scripts
- protecoes basicas contra SSRF e acesso a redes internas
- scanners modulares para postura web e exposicao
- score de risco inicial
- console ao vivo com progresso da varredura
- relatorio em PDF em linguagem simples
- endpoint JSON de resultados

O objetivo do produto e servir como plataforma de exposure assessment e triagem de seguranca, sem se posicionar como substituto de um pentest manual aprofundado.

## Principais Recursos

### Interface e Operacao

- dashboard web para iniciar scans autorizados
- acompanhamento em tempo real com console estilo terminal
- worker separado para processar scans longos sem travar a interface
- progresso por etapa e tempo estimado de execucao

### Motor de Scan

- validacao e normalizacao de alvo
- SSRF guard com bloqueio de localhost, IPs privados e metadata endpoints
- cliente HTTP seguro com `verify=True`
- crawler BFS com limite de profundidade, paginas e requisicoes
- deduplicacao de achados
- scoring inicial de risco
- labels basicos de compliance

### Scanners Implementados

- resolucao DNS
- fingerprint inicial de tecnologia
- headers HTTP de seguranca
- TLS basico
- cookies
- CORS e sinais de anti-CSRF
- metodos HTTP e cache
- caminhos sensiveis comuns
- source maps publicos

### Saida

- pagina de resultados no sistema
- endpoint JSON com findings e assets
- relatorio PDF com linguagem simples para publico leigo

## Stack Tecnica

- Python 3.12
- FastAPI
- SQLAlchemy
- PostgreSQL
- Worker Python em background
- Jinja2
- ReportLab
- Docker / Docker Compose

## Estrutura do Projeto

```text
app/
  core/          # config, validacao de alvo, ssrf guard, http client, crawler
  db/            # base, sessao e modelos
  engine/        # contexto, orchestrator, dedupe, risco, compliance
  reporting/     # pdf, json e builder de relatorios
  scanners/      # scanners organizados por dominio
  schemas/       # contratos de entrada e saida
  static/        # css
  templates/     # interface web
  tests/         # testes unitarios e integracao
  workers/       # tasks e worker wrappers
```

## Como Rodar Localmente

### Requisitos

- Docker Desktop
- Docker Compose

### Passos

1. Clone o projeto.
2. Crie seu arquivo `.env` a partir do exemplo:

```powershell
Copy-Item .env.example .env
```

3. Suba os containers:

```powershell
docker compose up --build -d
```

4. Acesse:

```text
http://localhost:8000
```

### Comandos uteis

Subir o ambiente:

```powershell
docker compose up --build -d
```

Ver logs:

```powershell
docker compose logs web --tail 100
docker compose logs worker --tail 100
```

Parar o ambiente:

```powershell
docker compose down
```

## Variaveis de Ambiente

O projeto usa `.env` para configuracao local. O arquivo versionado deve ser o `.env.example`, enquanto o `.env` real deve ficar apenas na sua maquina ou no provedor de deploy.

Principais grupos:

- aplicacao
- banco de dados
- budgets e timeouts de scan
- ajustes de build Docker para Windows

Veja o arquivo `.env.example` como referencia.

## Fluxo de Uso

1. O usuario informa a URL autorizada.
2. O sistema cria uma varredura e coloca na fila.
3. O worker valida o alvo e aplica as protecoes de SSRF.
4. O crawler descobre paginas, formularios e scripts.
5. Os scanners rodam em sequencia.
6. Os achados sao deduplicados e pontuados.
7. Os resultados aparecem na interface.
8. O relatorio PDF pode ser baixado ao final.

## Endpoints Principais

- `GET /`
- `POST /scans`
- `GET /scans/{scan_id}`
- `GET /scans/{scan_id}/results`
- `GET /scans/{scan_id}/report.pdf`
- `GET /health`

## Estado Atual do Projeto

O sistema ja esta funcional para uso inicial, mas ainda esta em evolucao.

Ja implementado:

- base arquitetural modular
- crawler real
- protecao SSRF inicial
- scanners de Fase 1
- PDF simples
- JSON de resultados

Preparado para evoluir:

- descoberta mais profunda de APIs
- GraphQL
- modo autenticado
- LGPD e PII scanner
- authorization flaws e business logic
- relatorio tecnico/executivo separados

## Seguranca e Responsabilidade

Este projeto foi desenhado para uso autorizado. Nao execute varreduras em dominios, APIs ou ativos sem permissao explicita.

Regras importantes:

- nao substitui pentest manual completo
- nao deve ser usado como exploit framework
- nao executa testes destrutivos por padrao
- evidencias sensiveis devem ser tratadas com cuidado

## Publicacao em Producao

Para publicar na internet, o caminho recomendado e usar:

- um servico web para o FastAPI
- um worker separado
- PostgreSQL gerenciado
- dominio proprio
- HTTPS

Plataformas recomendadas:

- Render
- Fly.io

## Roadmap

- separar relatorio executivo e tecnico
- ampliar scanners de frontend e API
- adicionar LGPD/PII como primeira classe
- incluir export JSON persistido como artefato
- melhorar testes unitarios e de integracao
- suportar modo autenticado

## Licenca

Defina aqui a licenca que voce pretende usar ao publicar o repositorio.
