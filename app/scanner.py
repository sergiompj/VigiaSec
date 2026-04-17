from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

from app.config import get_settings
from app.models import SeverityLevel


settings = get_settings()


@dataclass
class ScanFinding:
    category: str
    title: str
    severity: SeverityLevel
    evidence: str
    impact: str
    recommendation: str


COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
}

COMMON_EXPOSED_PATHS = [
    ".env",
    ".git/config",
    "robots.txt",
    "sitemap.xml",
    "admin",
    "login",
    "api/docs",
    "swagger",
    "openapi.json",
    "backup.zip",
    "phpinfo.php",
]

SECURITY_HEADERS = {
    "content-security-policy": "Define uma politica para reduzir XSS e carregamento indevido de recursos.",
    "strict-transport-security": "Forca uso de HTTPS em navegadores compativeis.",
    "x-content-type-options": "Evita MIME sniffing indevido.",
    "x-frame-options": "Reduz risco de clickjacking.",
    "referrer-policy": "Controla vazamento de origem em navegacao.",
    "permissions-policy": "Restringe acesso a APIs sensiveis do navegador.",
}


def normalize_target(target_url: str) -> tuple[str, str]:
    parsed = urlparse(target_url)
    scheme = parsed.scheme or "https"
    host = parsed.hostname or ""
    normalized = f"{scheme}://{host}"
    if parsed.port:
        normalized = f"{normalized}:{parsed.port}"
    if parsed.path and parsed.path != "/":
        normalized = f"{normalized}{parsed.path}"
    return normalized, host


def run_scan(target_url: str) -> tuple[str, list[ScanFinding]]:
    return run_scan_with_progress(target_url)


def run_scan_with_progress(
    target_url: str,
    progress_callback=None,
) -> tuple[str, list[ScanFinding]]:
    normalized_url, host = normalize_target(target_url)
    findings: list[ScanFinding] = []

    def notify(step_index: int, total_steps: int, step_name: str, detail: str) -> None:
        if progress_callback is None:
            return
        progress_callback(step_index=step_index, total_steps=total_steps, step_name=step_name, detail=detail)

    with httpx.Client(
        follow_redirects=True,
        timeout=httpx.Timeout(settings.scan_read_timeout, connect=settings.scan_connect_timeout),
        verify=False,
        headers={"User-Agent": "SistemaSegurancaScanner/0.1"},
    ) as client:
        total_steps = 8

        notify(1, total_steps, "Conectando ao alvo", f"Iniciando requisicao principal para {normalized_url}.")
        response = client.get(normalized_url)

        notify(2, total_steps, "Analisando headers", "Verificando headers HTTP de seguranca.")
        findings.extend(check_security_headers(response))

        notify(3, total_steps, "Analisando cookies", "Inspecionando atributos Secure, HttpOnly e SameSite.")
        findings.extend(check_cookies(response))

        notify(4, total_steps, "Verificando CORS", "Revisando configuracao cross-origin da resposta principal.")
        findings.extend(check_cors(response))

        notify(5, total_steps, "Buscando exposicoes comuns", "Testando caminhos sensiveis conhecidos.")
        findings.extend(check_common_paths(client, normalized_url))

        notify(6, total_steps, "Validando TLS", f"Abrindo conexao TLS para {host}:443.")
        findings.extend(check_tls(host))

        notify(7, total_steps, "Mapeando portas", f"Testando portas publicas comuns em {host}.")
        findings.extend(check_open_ports(host))

        notify(8, total_steps, "Mapeando frontend", "Lendo scripts e formularios publicos da pagina inicial.")
        findings.extend(check_frontend_exposure(response, normalized_url))

    summary = build_summary(findings, normalized_url)
    return summary, findings


def check_security_headers(response: httpx.Response) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    for header, description in SECURITY_HEADERS.items():
        if header not in response.headers:
            findings.append(
                ScanFinding(
                    category="headers",
                    title=f"Header ausente: {header}",
                    severity=SeverityLevel.medium,
                    evidence=f"A resposta principal nao retornou o header `{header}`.",
                    impact=f"Configuracoes de hardening do navegador ficam incompletas. {description}",
                    recommendation=f"Configurar o header `{header}` nas respostas da aplicacao e no proxy reverso.",
                )
            )
    server_header = response.headers.get("server")
    if server_header:
        findings.append(
            ScanFinding(
                category="headers",
                title="Servidor exposto em header HTTP",
                severity=SeverityLevel.low,
                evidence=f"O header `Server` retornou `{server_header}`.",
                impact="Versoes e tecnologias expostas ajudam um atacante a ajustar enumeracao e procurar CVEs.",
                recommendation="Avaliar mascarar ou remover o header `Server` quando possivel.",
            )
        )
    return findings


def check_cookies(response: httpx.Response) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    cookies = response.headers.get_list("set-cookie")
    for cookie in cookies[: settings.scan_max_findings_per_category]:
        lowered = cookie.lower()
        if "secure" not in lowered:
            findings.append(
                ScanFinding(
                    category="cookies",
                    title="Cookie sem atributo Secure",
                    severity=SeverityLevel.high,
                    evidence=f"O cookie retornado nao contem `Secure`: `{cookie[:180]}`",
                    impact="Cookies de sessao podem circular sem protecao adequada caso haja trafego inseguro ou erro de configuracao.",
                    recommendation="Adicionar o atributo `Secure` em cookies sensiveis e garantir HTTPS obrigatorio.",
                )
            )
        if "httponly" not in lowered:
            findings.append(
                ScanFinding(
                    category="cookies",
                    title="Cookie sem atributo HttpOnly",
                    severity=SeverityLevel.high,
                    evidence=f"O cookie retornado nao contem `HttpOnly`: `{cookie[:180]}`",
                    impact="Em um cenario de XSS, cookies sem `HttpOnly` ficam mais expostos a roubo via JavaScript.",
                    recommendation="Adicionar o atributo `HttpOnly` para cookies de autenticacao e sessao.",
                )
            )
        if "samesite" not in lowered:
            findings.append(
                ScanFinding(
                    category="cookies",
                    title="Cookie sem atributo SameSite",
                    severity=SeverityLevel.medium,
                    evidence=f"O cookie retornado nao contem `SameSite`: `{cookie[:180]}`",
                    impact="A ausencia de `SameSite` pode aumentar a superficie para CSRF em fluxos autenticados.",
                    recommendation="Definir `SameSite=Lax` ou `SameSite=Strict` conforme o comportamento esperado do sistema.",
                )
            )
    return findings


def check_cors(response: httpx.Response) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    acao = response.headers.get("access-control-allow-origin")
    acac = response.headers.get("access-control-allow-credentials")
    if acao == "*":
        severity = SeverityLevel.high if acac and acac.lower() == "true" else SeverityLevel.medium
        findings.append(
            ScanFinding(
                category="cors",
                title="CORS excessivamente permissivo",
                severity=severity,
                evidence=(
                    "A resposta principal retornou `Access-Control-Allow-Origin: *`"
                    f"{' e credenciais habilitadas' if acac and acac.lower() == 'true' else ''}."
                ),
                impact="Aplicacoes ou APIs podem aceitar chamadas cross-origin de forma mais ampla do que o necessario.",
                recommendation="Restringir origens confiaveis explicitamente e revisar uso de credenciais em CORS.",
            )
        )
    return findings


def check_common_paths(client: httpx.Client, base_url: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    for path in COMMON_EXPOSED_PATHS:
        if len(findings) >= settings.scan_max_findings_per_category:
            break
        url = urljoin(f"{base_url.rstrip('/')}/", path)
        try:
            response = client.get(url)
        except httpx.HTTPError:
            continue
        if response.status_code == 200:
            severity = SeverityLevel.medium
            if path in {".env", ".git/config", "backup.zip", "phpinfo.php", "openapi.json"}:
                severity = SeverityLevel.high
            findings.append(
                ScanFinding(
                    category="exposure",
                    title=f"Caminho sensivel acessivel: /{path}",
                    severity=severity,
                    evidence=f"O caminho `{url}` respondeu com status 200.",
                    impact="Arquivos ou endpoints sensiveis acessiveis podem expor configuracao, credenciais, estrutura interna ou documentacao de API.",
                    recommendation="Restringir o acesso ao recurso, remover artefatos indevidos e revisar publicacao no ambiente.",
                )
            )
    return findings


def check_tls(host: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=settings.scan_connect_timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure_sock:
                cert = secure_sock.getpeercert()
                if not cert:
                    findings.append(
                        ScanFinding(
                            category="tls",
                            title="Certificado TLS nao retornado",
                            severity=SeverityLevel.high,
                            evidence=f"Nenhum certificado legivel foi retornado por `{host}:443`.",
                            impact="A protecao da conexao pode estar quebrada ou mal configurada.",
                            recommendation="Validar o termino TLS no servidor ou proxy e publicar certificado confiavel.",
                        )
                    )
    except Exception as exc:
        findings.append(
            ScanFinding(
                category="tls",
                title="Falha ao validar servico TLS",
                severity=SeverityLevel.info,
                evidence=f"Nao foi possivel estabelecer conexao TLS em `{host}:443`: {exc}",
                impact="O host pode nao expor HTTPS diretamente, pode usar outro endpoint ou bloquear conexoes de teste.",
                recommendation="Confirmar se o dominio principal deveria responder em HTTPS e revisar configuracao do endpoint.",
            )
        )
    return findings


def check_open_ports(host: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    for port, label in COMMON_PORTS.items():
        try:
            with socket.create_connection((host, port), timeout=1.5):
                severity = SeverityLevel.low
                if port in {21, 22, 25, 3306, 5432, 6379, 3389}:
                    severity = SeverityLevel.medium
                findings.append(
                    ScanFinding(
                        category="network",
                        title=f"Porta publica aberta: {port}/{label}",
                        severity=severity,
                        evidence=f"O host `{host}` aceitou conexao TCP na porta {port}.",
                        impact="Servicos expostos ampliam a superficie de ataque e podem permitir enumeracao ou exploracao direcionada.",
                        recommendation="Confirmar necessidade da exposicao publica e restringir servicos nao essenciais via firewall ou segmentacao.",
                    )
                )
        except OSError:
            continue
    return findings


def check_frontend_exposure(response: httpx.Response, base_url: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    soup = BeautifulSoup(response.text, "html.parser")
    scripts = [script.get("src") for script in soup.find_all("script") if script.get("src")]
    for script in scripts[: settings.scan_max_findings_per_category]:
        script_url = urljoin(base_url, script)
        if any(marker in script_url.lower() for marker in ("swagger", "openapi", "graphql")):
            findings.append(
                ScanFinding(
                    category="frontend",
                    title="Referencia potencialmente sensivel em asset frontend",
                    severity=SeverityLevel.low,
                    evidence=f"O HTML principal referencia o asset `{script_url}`.",
                    impact="Bundles ou assets publicos podem revelar rotas internas, integracoes e padroes de autenticacao para um atacante.",
                    recommendation="Revisar assets publicados e evitar expor referencias desnecessarias a ambientes internos ou documentacao sensivel.",
                )
            )
    forms = list(iter_forms(soup))
    if forms:
        findings.append(
            ScanFinding(
                category="mapping",
                title="Formularios detectados na superficie publica",
                severity=SeverityLevel.info,
                evidence=f"Foram identificados {len(forms)} formulario(s) na pagina inicial.",
                impact="Formularios sao pontos naturais de validacao insuficiente, XSS, CSRF e abuso de autenticacao e devem ser priorizados na analise manual.",
                recommendation="Revisar validacao de entrada, CSRF, autenticacao e controles de erro nos formularios encontrados.",
            )
        )
    return findings


def iter_forms(soup: BeautifulSoup) -> Iterable[str]:
    for form in soup.find_all("form"):
        action = form.get("action") or ""
        yield action


def build_summary(findings: list[ScanFinding], normalized_url: str) -> str:
    counters = {level.value: 0 for level in SeverityLevel}
    for finding in findings:
        counters[finding.severity.value] += 1
    return (
        f"Varredura concluida para {normalized_url}. "
        f"Achados: {counters['critical']} criticos, {counters['high']} altos, "
        f"{counters['medium']} medios, {counters['low']} baixos e {counters['info']} informativos."
    )
