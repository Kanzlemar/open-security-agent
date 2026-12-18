"""Self-contained HTML reports in the Open Security Agent site design.

Two reports: every finding of one assessment, and every fix between two assessments. Each is a
single HTML file with inline styles, no scripts and no external requests, so it opens offline and
can be printed to PDF. Every value is HTML-escaped; reports contain locations, categories and
counts, never source lines or secret values.
"""
from html import escape

SEVERITY_COLOR = {"critical": "#f87171", "high": "#fb923c", "medium": "#facc15", "low": "#a4e3ff",
                  "unrated": "#9fb2a6", "info": "#a3e635"}
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unrated": 4, "info": 5}

TEXT = {
    "en": {
        "findings_title": "Security findings", "fixes_title": "Applied fixes",
        "target": "Software", "revision": "Revision", "generated": "Generated", "version": "Toolkit",
        "actionable": "Findings to act on", "high_plus": "Critical and high", "files_affected": "Files affected",
        "files_scanned": "Files analysed", "pqc": "Post-quantum migration items",
        "severity_mix": "How serious they are", "fix_first": "Fix these first",
        "accepted_risk": "Accepted risk", "accepted_until": "Accepted risk until", "exception_expired": "Exception expired",
        "by_category": "What was found", "category": "Type", "count": "Count", "severity": "Severity",
        "meaning": "What it means", "how_to_fix": "How to fix", "top_files": "Files with the most findings",
        "coverage": "What was analysed", "analyzer": "Analyzer", "complete": "Complete", "yes": "yes", "no": "no",
        "all_findings": "All findings", "location": "Location", "none": "Nothing in this group.",
        "fix_rate": "Fix rate", "fixed": "Fixed", "still_open": "Still open", "new": "New",
        "combined_rate": "Fix rate (analyzers + review)", "verified_by_analyzers": "Verified by analyzers",
        "attested_by_reviewer": "Attested by reviewer", "accepted_by_owner": "Accepted by owner",
        "manual_title": "Findings confirmed by manual review", "manual_note": "Fixes in this list were attested by the "
        "reviewer in the manual ledger; the tool did not re-check them. Analyzer-verified closures are listed above.",
        "manual_no_evidence": "{n} attested fix(es) have no evidence (commit, PR or test). Add it to the ledger.",
        "status_fixed": "Fixed", "status_open": "Open", "status_accepted": "Accepted by owner", "status_wont-fix": "Won't fix",
        "evidence_col": "Evidence",
        "files_changed": "Files changed", "before": "Before", "after": "After",
        "progress": "Progress by severity", "fixed_list": "What was fixed",
        "unverified": "No longer detected; closure needs review",
        "unverified_note": "Check the file hashes and assessment coverage before accepting these as fixes.",
        "open_list": "Still open", "new_list": "New since the first assessment",
        "evidence": {"code-changed": "code changed", "file-removed": "file removed", "file-unchanged": "file unchanged",
                     "missing-file-evidence": "file hashes unavailable", "comparison-limited": "coverage differs", "not-detected": "not detected",
                     "analyzer-incomplete": "its analyzer stopped at a limit"},
        "not_verifiable": "Not verifiable", "not_verifiable_why": "Not verifiable: the scan was incomplete",
        "partial_why": "Rate covers {comparable} of {total} actionable findings. Not verifiable for the rest because these analyzers stopped at a limit",
        "limit_hint": "Raise the limit or scan by part (assess --split) to verify these.",
        "warnings": {"target-name-differs": "The two assessments name different software.",
                     "analyzer-set-differs": "Different analyzers ran in the two assessments, so some differences come from coverage.",
                     "incomplete-scan": "One of the assessments did not finish reading every file.",
                     "tool-version-differs": "The two assessments used different toolkit versions."},
        "of": "of", "actionable_short": "actionable", "fixed_of": "fixed of",
        "basis": "Static analysis of the source code. Each finding is a candidate with a location to review; it does not prove that an attack succeeds against the running system. No source code or secret values are included in this report.",
        "fix_basis": "Static closure rate = disappearing actionable findings with changed file hashes / actionable baseline findings whose analyzer finished in both runs × 100. Planning (info) items are not counted as open. Validate the behavior with a regression test.",
        "sev": {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "unrated": "Unrated", "info": "Planning"},
        "source": "Input from", "chain": "Through", "sanitized": "Sanitized by", "sibling": "Guarded neighbour",
        "occurrences": "Occurrences", "bits": "Key size", "rule": "Rule", "field": "Field", "observed": "Observed",
        "guidance": "Guidance", "component": "Component", "signal": "Signal", "check": "Check",
        "data_layer": "Data libraries", "data_layer_title": "Data layer",
        "data_layer_none": "none identified. Declare them with --libraries or `[stack] libraries` in .osa.toml, so data sinks are judged by the right library",
        "family": {"document-db": "document database", "sql": "SQL", "other-datastore": "other data store"},
        "ruled_out": "Not applicable to this data layer", "candidates": "Calls matched and not reported",
        "ruled_out_note": "These calls matched a data-layer sink and were not reported because the project does not use that kind of library: a query-builder `.where()` binds its parameter, and a document-database query needs a document database. If the project uses a library this scan cannot see, declare it with --libraries and run again.",
        "eg": "e.g.", "context": "Context", "confidence": "Confidence", "needs_validation": "needs validation",
        "contexts": {"local-development": "local development, kept at low", "possibly-local-development": "possibly local development: confirm and declare it in .osa.toml"},
        "context_basis": {},
        "layer": "Data library", "layer_unidentified": "not identified in scope: confirm which library this call belongs to",
        "layer_syntax": "MongoDB query syntax", "layer_raw": "raw SQL method",
    },
    "pt": {
        "findings_title": "Achados de segurança", "fixes_title": "Correções aplicadas",
        "target": "Software", "revision": "Revisão", "generated": "Gerado em", "version": "Toolkit",
        "actionable": "Achados para corrigir", "high_plus": "Críticos e altos", "files_affected": "Arquivos afetados",
        "files_scanned": "Arquivos analisados", "pqc": "Itens de migração pós-quântica",
        "severity_mix": "Gravidade", "fix_first": "Corrija primeiro",
        "accepted_risk": "Risco aceito", "accepted_until": "Risco aceito até", "exception_expired": "Exceção vencida",
        "by_category": "O que foi encontrado", "category": "Tipo", "count": "Qtd.", "severity": "Gravidade",
        "meaning": "O que significa", "how_to_fix": "Como corrigir", "top_files": "Arquivos com mais achados",
        "coverage": "O que foi analisado", "analyzer": "Analisador", "complete": "Completo", "yes": "sim", "no": "não",
        "all_findings": "Todos os achados", "location": "Local", "none": "Nada neste grupo.",
        "fix_rate": "Taxa de correção", "fixed": "Corrigidos", "still_open": "Ainda abertos", "new": "Novos",
        "combined_rate": "Taxa de correção (análise + revisão)", "verified_by_analyzers": "Verificados pela análise",
        "attested_by_reviewer": "Atestados pelo revisor", "accepted_by_owner": "Aceitos pelo dono",
        "manual_title": "Achados confirmados na revisão manual", "manual_note": "As correções desta lista foram atestadas "
        "pelo revisor no ledger manual; a ferramenta não as reconferiu. As verificadas pela análise estão acima.",
        "manual_no_evidence": "{n} correção(ões) atestada(s) sem evidência (commit, PR ou teste). Acrescente no ledger.",
        "status_fixed": "Corrigido", "status_open": "Aberto", "status_accepted": "Aceito pelo dono", "status_wont-fix": "Não será corrigido",
        "evidence_col": "Evidência",
        "files_changed": "Arquivos alterados", "before": "Antes", "after": "Depois",
        "progress": "Progresso por gravidade", "fixed_list": "O que foi corrigido",
        "unverified": "Achados ausentes que precisam de revisão",
        "unverified_note": "Confira os hashes e a cobertura antes de aceitar a correção.",
        "open_list": "Ainda abertos", "new_list": "Novos desde a primeira avaliação",
        "evidence": {"code-changed": "código alterado", "file-removed": "arquivo removido", "file-unchanged": "arquivo inalterado",
                     "missing-file-evidence": "faltam hashes", "comparison-limited": "cobertura diferente", "not-detected": "não detectado",
                     "analyzer-incomplete": "o analisador parou num limite"},
        "not_verifiable": "Não verificável", "not_verifiable_why": "Não verificável: a varredura ficou incompleta",
        "partial_why": "A taxa cobre {comparable} de {total} achados acionáveis. Não verificável no resto porque estes analisadores pararam num limite",
        "limit_hint": "Aumente o limite ou varra por parte (assess --split) para verificar estes.",
        "warnings": {"target-name-differs": "As duas avaliações têm nomes de software diferentes.",
                     "analyzer-set-differs": "Analisadores diferentes rodaram nas duas avaliações; parte da diferença vem da cobertura.",
                     "incomplete-scan": "Uma das avaliações não terminou de ler todos os arquivos.",
                     "tool-version-differs": "As duas avaliações usaram versões diferentes do toolkit."},
        "of": "de", "actionable_short": "para corrigir", "fixed_of": "corrigidos de",
        "basis": "Análise estática do código-fonte. Cada achado é um candidato com local para revisar; não prova que um ataque funciona no sistema em execução. Este relatório não contém código-fonte nem valores secretos.",
        "fix_basis": "Taxa estática = achados acionáveis ausentes com hashes alterados / achados acionáveis iniciais cujo analisador terminou nas duas rodadas × 100. Itens de planejamento (info) não contam como abertos. Valide o comportamento com um teste de regressão.",
        "sev": {"critical": "Crítico", "high": "Alto", "medium": "Médio", "low": "Baixo", "unrated": "Sem nota", "info": "Planejamento"},
        "source": "Entrada vinda de", "chain": "Passando por", "sanitized": "Sanitizado por", "sibling": "Rota vizinha protegida",
        "occurrences": "Ocorrências", "bits": "Tamanho da chave", "rule": "Regra", "field": "Campo", "observed": "Observado",
        "guidance": "Orientação", "component": "Componente", "signal": "Sinal", "check": "Verificação",
        "data_layer": "Bibliotecas de dados", "data_layer_title": "Camada de dados",
        "data_layer_none": "nenhuma identificada. Declare com --libraries ou `[stack] libraries` no .osa.toml, para que cada chamada seja julgada pela biblioteca certa",
        "family": {"document-db": "banco de documentos", "sql": "SQL", "other-datastore": "outro armazenamento"},
        "ruled_out": "Não se aplica a esta camada de dados", "candidates": "Chamadas encontradas e não reportadas",
        "ruled_out_note": "Estas chamadas batem com um padrão de acesso a dados e não foram reportadas porque o projeto não usa esse tipo de biblioteca: o `.where()` de um query builder envia o valor como parâmetro, e uma consulta de banco de documentos exige um banco de documentos. Se o projeto usa uma biblioteca que esta análise não enxerga, declare com --libraries e rode de novo.",
        "eg": "ex.:", "context": "Contexto", "confidence": "Confiança", "needs_validation": "precisa de validação",
        "contexts": {"local-development": "desenvolvimento local, mantido em baixo", "possibly-local-development": "possivelmente desenvolvimento local: confirme e declare no .osa.toml"},
        "context_basis": {"declared by the owner": "declarado pelo responsável", "file name": "nome do arquivo", "folder": "pasta",
                          "only stock backing services, nothing built or deployed": "só serviços de apoio prontos, nada construído ou implantado"},
        "layer": "Biblioteca de dados", "layer_unidentified": "não identificada no escopo: confirme a qual biblioteca esta chamada pertence",
        "layer_syntax": "sintaxe de consulta do MongoDB", "layer_raw": "método de SQL cru",
    },
}

# Plain-language catalog: name, what it means, how to fix. One entry per category the analyzers emit.
CATALOG = {
    "host-configuration": (
        ("Server configuration", "A setting on the running server (SSH, firewall, listening services) weakens it, as read from command output collected on the host.",
         "Change the setting on the host as the guidance says, collect the command output again and re-run the assessment."),
        ("Configuração do servidor", "Uma configuração do servidor em produção (SSH, firewall, serviços escutando) o enfraquece, lida da saída de comandos coletada no host.",
         "Mude a configuração no host como a orientação diz, colete a saída do comando de novo e rode a avaliação outra vez.")),
    "sql-injection": (
        ("SQL injection", "Data sent by a user is pasted into a database query, so it can change what the query does — read, change or delete data.",
         "Use bound parameters (placeholders) for every value in a query instead of building the SQL string."),
        ("Injeção de SQL", "Dados enviados pelo usuário são colados dentro de uma consulta ao banco e podem mudar o que ela faz — ler, alterar ou apagar dados.",
         "Use parâmetros (placeholders) para cada valor da consulta em vez de montar o texto do SQL.")),
    "ldap-injection": (
        ("LDAP injection", "User data is placed into an LDAP search filter, so it can change which directory entries the query matches or authenticates.",
         "Escape the value for an LDAP filter (RFC 4515) or use a parameterised filter builder; never concatenate input into the filter string."),
        ("Injeção de LDAP", "Dados do usuário entram num filtro de busca LDAP e podem mudar quais entradas do diretório a consulta casa ou autentica.",
         "Escape o valor para filtro LDAP (RFC 4515) ou use um construtor de filtro parametrizado; nunca concatene entrada no filtro.")),
    "nosql-injection": (
        ("NoSQL injection", "User input reaches a document query operator or server-side JavaScript filter ($where), allowing filter bypass or code execution.",
         "Coerce query inputs to scalar types, reject operator keys starting with $, and never build $where expressions from user input."),
        ("Injeção de NoSQL", "Dados do usuário chegam a operadores de consulta ou filtros JavaScript ($where), permitindo burlar filtros ou executar código.",
         "Converta entradas para tipos escalares, rejeite chaves iniciadas por $ e nunca monte expressões $where com dados do usuário.")),
    "command-injection": (
        ("Command injection", "User data reaches an operating-system command, so an attacker may run their own commands on the server.",
         "Pass arguments as a list without a shell, or avoid running commands with user data at all."),
        ("Injeção de comando", "Dados do usuário chegam a um comando do sistema operacional; um atacante pode rodar comandos próprios no servidor.",
         "Passe os argumentos como lista, sem shell, ou evite rodar comandos com dados do usuário.")),
    "argument-injection": (
        ("Argument injection", "User data becomes an argument of a program the server runs and may change its options.",
         "Validate the value against an allowlist and put `--` before user-supplied arguments."),
        ("Injeção de argumento", "Dados do usuário viram argumento de um programa executado pelo servidor e podem mudar suas opções.",
         "Valide o valor contra uma lista permitida e coloque `--` antes de argumentos vindos do usuário.")),
    "code-injection": (
        ("Code injection", "User data is evaluated as program code (eval, exec, new Function).",
         "Remove dynamic evaluation; parse the input as data instead."),
        ("Injeção de código", "Dados do usuário são executados como código do programa (eval, exec, new Function).",
         "Remova a execução dinâmica e trate a entrada como dado.")),
    "unsafe-deserialization": (
        ("Unsafe deserialization", "User data is loaded with a format that can create objects and run code (pickle, yaml.load).",
         "Use a safe loader (yaml.safe_load, JSON) and never deserialize untrusted data into objects."),
        ("Desserialização insegura", "Dados do usuário são carregados num formato capaz de criar objetos e executar código (pickle, yaml.load).",
         "Use um carregador seguro (yaml.safe_load, JSON) e nunca desserialize dados não confiáveis em objetos.")),
    "ssrf": (
        ("Server-side request forgery", "The server fetches a URL chosen by the user, which can reach internal services or cloud metadata.",
         "Allow only known destinations and block internal and metadata addresses."),
        ("Requisição forjada pelo servidor (SSRF)", "O servidor busca uma URL escolhida pelo usuário, que pode alcançar serviços internos ou metadados da nuvem.",
         "Permita só destinos conhecidos e bloqueie endereços internos e de metadados.")),
    "path-traversal": (
        ("Path traversal", "A file path built from user data can point outside the intended folder (../).",
         "Resolve the path against a fixed root folder and reject anything that leaves it."),
        ("Path traversal", "Um caminho de arquivo montado com dados do usuário pode apontar para fora da pasta prevista (../).",
         "Resolva o caminho a partir de uma pasta raiz fixa e rejeite o que sair dela.")),
    "template-injection": (
        ("Template injection", "User data is rendered as a template or raw HTML, which can run code or scripts.",
         "Pass user data as template variables with escaping on; never as the template itself."),
        ("Injeção de template", "Dados do usuário são renderizados como template ou HTML cru, o que pode executar código ou scripts.",
         "Passe dados do usuário como variáveis com escape ativo; nunca como o template em si.")),
    "xss": (
        ("Cross-site scripting", "User data is written into an HTML page without escaping (innerHTML, document.write, res.send of HTML), so a script carried in the data runs in a visitor's browser.",
         "Render the data as text (textContent, template escaping) or sanitize it with DOMPurify before it reaches an HTML sink."),
        ("Cross-site scripting (XSS)", "Dados do usuário são escritos numa página HTML sem escape (innerHTML, document.write, res.send de HTML); um script carregado nos dados roda no navegador do visitante.",
         "Renderize os dados como texto (textContent, escape do template) ou sanitize com DOMPurify antes de chegar a um destino HTML.")),
    "open-redirect": (
        ("Open redirect", "The app redirects to a URL taken from the request, which helps phishing.",
         "Redirect only to relative paths or to an allowlist of hosts."),
        ("Redirecionamento aberto", "O app redireciona para uma URL vinda da requisição, o que ajuda golpes de phishing.",
         "Redirecione só para caminhos relativos ou para uma lista de hosts permitidos.")),
    "missing-auth-guard": (
        ("Route without its access check", "A route that changes data or reaches a record by ID has no authorization check, while similar routes next to it do. Anyone may be able to use it.",
         "Add the same guard (login, permission or ownership check) the neighbouring routes use, on the server."),
        ("Rota sem verificação de acesso", "Uma rota que altera dados ou acessa um registro por ID não tem verificação de autorização, enquanto as rotas vizinhas têm. Qualquer pessoa pode conseguir usá-la.",
         "Adicione no servidor a mesma proteção (login, permissão ou dono do registro) que as rotas vizinhas usam.")),
    "guard-from-global-middleware": (
        ("Route relying on global protection", "The route has no check of its own and depends on an app-wide middleware being registered before it.",
         "Confirm the global middleware covers this route, or add an explicit guard."),
        ("Rota dependente de proteção global", "A rota não tem verificação própria e depende de um middleware global registrado antes dela.",
         "Confirme que o middleware global cobre esta rota ou adicione uma proteção explícita.")),
    "private-key-material": (
        ("Private key in the code", "A private key is stored in the repository. Anyone with read access has it.",
         "Remove it, rotate the key, and load keys from a secrets manager."),
        ("Chave privada no código", "Uma chave privada está guardada no repositório. Quem tem acesso de leitura tem a chave.",
         "Remova, gere uma chave nova e carregue chaves de um cofre de segredos.")),
    "tls-verification-disabled": (
        ("TLS verification turned off", "Certificate checks are disabled, so traffic can be read or changed in transit.",
         "Turn certificate verification back on and trust the right CA instead."),
        ("Verificação TLS desligada", "A checagem de certificado está desativada; o tráfego pode ser lido ou alterado no caminho.",
         "Reative a verificação de certificado e confie na autoridade certificadora correta.")),
    "jwt-none-algorithm": (
        ("JWT accepts no signature", "Tokens with algorithm 'none' are accepted, so anyone can forge a login token.",
         "Allow only the specific signing algorithm you use."),
        ("JWT aceita token sem assinatura", "Tokens com algoritmo 'none' são aceitos; qualquer um pode forjar um token de login.",
         "Permita só o algoritmo de assinatura que você usa.")),
    "jwt-mixed-algorithms": (
        ("JWT mixes HMAC and public-key algorithms", "A verifier accepts both kinds, which allows forging tokens with the public key.",
         "Accept exactly one algorithm family per key."),
        ("JWT mistura HMAC e chave pública", "O verificador aceita os dois tipos, o que permite forjar tokens com a chave pública.",
         "Aceite uma única família de algoritmo por chave.")),
    "weak-key-size": (
        ("Weak key size", "An RSA or Diffie-Hellman key below 2048 bits is requested; it can be broken.",
         "Use at least 3072-bit RSA, or move to elliptic-curve or post-quantum hybrids."),
        ("Chave fraca", "Uma chave RSA ou Diffie-Hellman menor que 2048 bits é usada; ela pode ser quebrada.",
         "Use RSA de pelo menos 3072 bits ou migre para curvas elípticas ou híbridos pós-quânticos.")),
    "weak-public-key": (
        ("Weak public key stored", "A stored RSA public key is below 2048 bits.",
         "Replace it with a key of at least 3072 bits."),
        ("Chave pública fraca", "Uma chave pública RSA guardada tem menos de 2048 bits.",
         "Troque por uma chave de pelo menos 3072 bits.")),
    "weak-algorithm": (
        ("Outdated algorithm", "MD5, SHA-1, DES, RC4 or a similar broken algorithm is named in the code. Some uses (like cache keys) are harmless.",
         "Check each use; for security purposes use SHA-256 or better and AES-GCM."),
        ("Algoritmo ultrapassado", "MD5, SHA-1, DES, RC4 ou similar aparece no código. Alguns usos (como chave de cache) são inofensivos.",
         "Revise cada uso; para segurança use SHA-256 ou melhor e AES-GCM.")),
    "post-quantum-migration": (
        ("Needs post-quantum migration", "RSA, elliptic-curve or Diffie-Hellman cryptography. Safe today, but planned to be retired by 2030–2035 because of quantum computers.",
         "Inventory it and plan a move to hybrid ML-KEM / ML-DSA, starting with key exchange."),
        ("Precisa de migração pós-quântica", "Criptografia RSA, curvas elípticas ou Diffie-Hellman. Segura hoje, mas com aposentadoria prevista para 2030–2035 por causa de computadores quânticos.",
         "Inventarie e planeje a migração para híbridos ML-KEM / ML-DSA, começando pela troca de chaves.")),
    "pre-standard-pqc": (
        ("Pre-standard post-quantum code", "Kyber, Dilithium or SPHINCS+ drafts that do not match the final standards.",
         "Move to the final ML-KEM, ML-DSA and SLH-DSA standards."),
        ("Pós-quântico pré-padrão", "Rascunhos Kyber, Dilithium ou SPHINCS+ que não batem com os padrões finais.",
         "Migre para os padrões finais ML-KEM, ML-DSA e SLH-DSA.")),
    "kubernetes-misconfiguration": (
        ("Kubernetes misconfiguration", "A deployment setting weakens isolation, such as privileged containers, root users or broad permissions.",
         "Apply the setting the guidance names and re-run the review."),
        ("Configuração Kubernetes insegura", "Uma configuração de deploy enfraquece o isolamento, como contêiner privilegiado, usuário root ou permissões amplas.",
         "Aplique o ajuste indicado na orientação e rode a revisão de novo.")),
    "agent-skill-supply-chain": (
        ("Risky AI skill or plugin", "An agent skill, rule or MCP config contains a pattern such as download-and-run or hidden instructions.",
         "Review the file before installing it; pin versions and remove the risky step."),
        ("Skill ou plugin de IA arriscado", "Uma skill, regra ou config MCP contém um padrão como baixar-e-executar ou instruções escondidas.",
         "Revise o arquivo antes de instalar; fixe versões e remova o passo arriscado.")),
    "agent-hook-risk": (
        ("Risky agent hook", "A hook that runs on every agent event downloads code, hides its program inline or encoded, or points at a missing script.",
         "Move the hook's logic into a reviewed script file in the repository and pin anything it installs."),
        ("Hook de agente arriscado", "Um hook que roda a cada evento do agente baixa código, esconde o programa inline ou codificado, ou aponta para um script inexistente.",
         "Leve a lógica do hook para um script revisado no repositório e fixe a versão do que ele instala.")),
    "agent-permission-risk": (
        ("Agent permissions too broad", "The agent configuration skips approval prompts, pre-approves unscoped tools or secret files, or redirects the model API.",
         "Scope allow rules to specific commands and paths, deny credential files, and keep API endpoints out of shared settings."),
        ("Permissões do agente amplas demais", "A configuração do agente pula as confirmações, pré-aprova ferramentas sem escopo ou arquivos secretos, ou redireciona a API do modelo.",
         "Restrinja as regras de allow a comandos e caminhos específicos, negue arquivos de credenciais e tire endpoints de API das configs compartilhadas.")),
    "mcp-server-risk": (
        ("Risky MCP server definition", "An MCP server starts from a package with no fixed version, runs downloaded code, or talks over plain HTTP.",
         "Pin an exact package version or image digest and use HTTPS for remote servers."),
        ("Servidor MCP arriscado", "Um servidor MCP sobe a partir de pacote sem versão fixa, roda código baixado ou conversa por HTTP sem criptografia.",
         "Fixe a versão exata do pacote ou o digest da imagem e use HTTPS em servidores remotos.")),
    "agent-config-secret": (
        ("Credential in agent configuration", "A token, key or password is written directly into an agent or MCP configuration file.",
         "Reference an environment variable or secret store instead, and rotate the exposed credential."),
        ("Credencial na configuração do agente", "Um token, chave ou senha está escrito direto num arquivo de configuração de agente ou MCP.",
         "Use uma variável de ambiente ou cofre de segredos e troque a credencial exposta.")),
    "detection-rule-quality": (
        ("Detection rule needs work", "A Sigma detection rule is missing metadata or has a condition that may not match as intended.",
         "Follow the check's guidance and validate the rule against sample logs."),
        ("Regra de detecção precisa de ajuste", "Uma regra Sigma está sem metadados ou tem uma condição que pode não casar como esperado.",
         "Siga a orientação da verificação e valide a regra com logs de exemplo.")),
    "dockerfile-root-user": (
        ("Container runs as root", "The image's final stage has no USER or switches to root, so a compromised process has root inside the container.",
         "Create a dedicated user and switch to it with USER before the final CMD."),
        ("Contêiner roda como root", "O estágio final da imagem não define USER ou volta para root; um processo comprometido fica com root dentro do contêiner.",
         "Crie um usuário dedicado e troque para ele com USER antes do CMD final.")),
    "dockerfile-remote-add": (
        ("Remote file added without verification", "ADD downloads a file from a URL at build time without checking what arrived.",
         "Use COPY for local files, or download, verify a checksum, then extract."),
        ("Arquivo remoto adicionado sem verificação", "O ADD baixa um arquivo de uma URL no build sem conferir o que chegou.",
         "Use COPY para arquivos locais, ou baixe, confira o checksum e só então extraia.")),
    "dockerfile-unpinned-base-image": (
        ("Base image not pinned", "The base image has no tag or uses latest, so each build may pull different software.",
         "Pin the base image to a version tag, ideally with a digest."),
        ("Imagem base sem versão fixa", "A imagem base não tem tag ou usa latest; cada build pode puxar um software diferente.",
         "Fixe a imagem base numa tag de versão, de preferência com digest.")),
    "dockerfile-base-image-digest": (
        ("Base image tag without digest", "A tag can be moved to different bytes; only a digest guarantees the same image.",
         "Pin the base image by digest (image@sha256:...)."),
        ("Imagem base sem digest", "Uma tag pode passar a apontar para outros bytes; só o digest garante a mesma imagem.",
         "Fixe a imagem base pelo digest (imagem@sha256:...).")),
    "dockerfile-curl-pipe-shell": (
        ("Downloaded script piped into a shell", "The build runs whatever a URL returns, with no check of what it is.",
         "Download the script, verify its checksum and run the reviewed file."),
        ("Script baixado direto no shell", "O build executa o que a URL devolver, sem conferir o conteúdo.",
         "Baixe o script, confira o checksum e execute o arquivo revisado.")),
    "dockerfile-eol-runtime": (
        ("Runtime out of support", "The runtime in the final image is past its upstream end of life and gets no security fixes.",
         "Move the image to a supported release of the runtime and rebuild."),
        ("Runtime fora de suporte", "O runtime da imagem final passou do fim de vida oficial e não recebe mais correções de segurança.",
         "Troque a imagem para uma versão com suporte do runtime e refaça o build.")),
    "dockerfile-eol-runtime-soon": (
        ("Runtime support ending soon", "The runtime in the final image reaches its upstream end of life within 120 days.",
         "Plan the move to a supported release before the end-of-life date."),
        ("Suporte do runtime acabando", "O runtime da imagem final chega ao fim de vida oficial em até 120 dias.",
         "Planeje a troca para uma versão com suporte antes da data de fim de vida.")),
    "compose-privileged-container": (
        ("Privileged container", "privileged: true gives the container almost every power of the host.",
         "Remove privileged and add only the capabilities the service needs."),
        ("Contêiner privilegiado", "privileged: true dá ao contêiner quase todos os poderes do host.",
         "Remova o privileged e adicione só as capabilities que o serviço precisa.")),
    "compose-docker-socket-mount": (
        ("Docker socket mounted", "Whoever controls this container controls the host's Docker daemon, which is root on the host.",
         "Remove the socket mount, or put a socket proxy with an allowlist in front of it."),
        ("Socket do Docker montado", "Quem controla este contêiner controla o Docker do host, o que equivale a root no host.",
         "Retire a montagem do socket ou coloque um proxy de socket com lista de permissões.")),
    "compose-host-network": (
        ("Host network mode", "The container shares the host's network stack and can reach every local service.",
         "Use a bridge network and publish only the needed ports."),
        ("Rede do host", "O contêiner usa a rede do host e alcança todo serviço local.",
         "Use uma rede bridge e publique só as portas necessárias.")),
    "compose-no-new-privileges-missing": (
        ("Privilege escalation not blocked", "Without no-new-privileges, a setuid binary inside the container can raise its privileges.",
         "Add security_opt: [\"no-new-privileges:true\"] to the service."),
        ("Escalada de privilégio não bloqueada", "Sem no-new-privileges, um binário setuid dentro do contêiner pode elevar privilégios.",
         "Adicione security_opt: [\"no-new-privileges:true\"] ao serviço.")),
    "compose-capabilities-not-dropped": (
        ("Linux capabilities not dropped", "The container keeps Docker's default capabilities, more than most services need.",
         "Add cap_drop: [ALL] and cap_add back only what the service requires."),
        ("Capabilities do Linux não removidas", "O contêiner mantém as capabilities padrão do Docker, mais do que a maioria dos serviços precisa.",
         "Adicione cap_drop: [ALL] e devolva com cap_add só o que o serviço exige.")),
    "compose-secret-in-command": (
        ("Credential on the command line", "A password or token in command, entrypoint or healthcheck shows in docker inspect and process lists.",
         "Pass it through an environment variable or a Docker secret."),
        ("Credencial na linha de comando", "Senha ou token em command, entrypoint ou healthcheck aparece no docker inspect e na lista de processos.",
         "Passe por variável de ambiente ou Docker secret.")),
    "compose-literal-secret-env": (
        ("Secret written in the Compose file", "A secret value is committed in the environment block instead of being referenced.",
         "Reference ${VAR} from an untracked .env or use a Docker secret, and rotate the exposed value."),
        ("Segredo escrito no Compose", "Um valor secreto está versionado no bloco environment em vez de referenciado.",
         "Use ${VAR} de um .env fora do git ou Docker secret, e troque o valor exposto.")),
    "compose-database-port-published": (
        ("Database port open on every interface", "The database or cache port is published on 0.0.0.0, reachable from outside the host if the firewall allows.",
         "Bind to 127.0.0.1 or remove the published port and use the internal network."),
        ("Porta do banco aberta em todas as interfaces", "A porta do banco ou cache está publicada em 0.0.0.0 e fica alcançável de fora se o firewall deixar.",
         "Ligue em 127.0.0.1 ou tire a porta publicada e use a rede interna.")),
    "compose-unpinned-image": (
        ("Image not pinned", "The service image has no tag or uses latest, so each pull may run different software.",
         "Pin the image to a version tag, ideally with a digest."),
        ("Imagem sem versão fixa", "A imagem do serviço não tem tag ou usa latest; cada pull pode rodar outro software.",
         "Fixe a imagem numa tag de versão, de preferência com digest.")),
    "compose-private-key-mount-writable": (
        ("Key store mounted writable", "A private key or certificate directory is mounted read-write into the container.",
         "Mount it read-only (:ro) unless the service must renew it."),
        ("Chaves montadas com escrita", "Um diretório de chave privada ou certificado está montado com escrita no contêiner.",
         "Monte como somente leitura (:ro), a menos que o serviço precise renovar.")),
    "edge-config-trusted-proxy-header-spoofable": (
        ("Client IP can be forged at the edge", "nginx trusts a client-IP header from public address ranges, and the origin does not make the proxy authenticate, so another tenant of the same CDN can choose the IP the app sees.",
         "Require authenticated origin pulls (ssl_verify_client with the CDN's origin CA) or a secret header, and firewall the origin to the proxy."),
        ("IP do cliente falsificável na borda", "O nginx confia no cabeçalho de IP vindo de faixas públicas e a origem não exige que o proxy se autentique; outro cliente do mesmo CDN pode escolher o IP que a aplicação vê.",
         "Exija authenticated origin pull (ssl_verify_client com a CA de origem do CDN) ou um cabeçalho secreto, e feche a origem para o proxy no firewall.")),
    "edge-config-ip-allowlist-on-spoofable-ip": (
        ("Access decided by a forgeable IP", "allow/deny authorizes by an address the trusted-proxy header can set.",
         "Lock the origin to the proxy first, or authorize by something the client cannot choose."),
        ("Acesso decidido por IP falsificável", "allow/deny libera acesso por um endereço que o cabeçalho do proxy confiável pode definir.",
         "Feche a origem para o proxy antes, ou autorize por algo que o cliente não escolhe.")),
    "edge-config-legacy-tls-protocol": (
        ("Old TLS versions enabled", "SSLv3, TLS 1.0 or TLS 1.1 is enabled; they have known weaknesses.",
         "Keep only TLSv1.2 and TLSv1.3 in ssl_protocols."),
        ("Versões antigas de TLS ligadas", "SSLv3, TLS 1.0 ou TLS 1.1 estão habilitados e têm fraquezas conhecidas.",
         "Deixe só TLSv1.2 e TLSv1.3 em ssl_protocols.")),
    "edge-config-pq-hybrid-group-missing": (
        ("No post-quantum key exchange", "The TLS server offers no hybrid post-quantum group, so recorded traffic could be decrypted by a future quantum computer.",
         "Offer X25519MLKEM768 first in ssl_ecdh_curve (OpenSSL 3.5+), keeping X25519 as fallback."),
        ("Sem troca de chaves pós-quântica", "O servidor TLS não oferece grupo híbrido pós-quântico; tráfego gravado hoje poderia ser decifrado por um computador quântico futuro.",
         "Ofereça X25519MLKEM768 primeiro em ssl_ecdh_curve (OpenSSL 3.5+), mantendo X25519 como alternativa.")),
    "edge-config-session-tickets-enabled": (
        ("TLS session tickets without key rotation", "Session tickets are on (nginx's default) with no rotated ticket keys, weakening forward secrecy.",
         "Set ssl_session_tickets off, or rotate ssl_session_ticket_key files."),
        ("Session tickets sem rotação de chave", "Os session tickets estão ligados (padrão do nginx) sem rotação de chave, o que enfraquece o sigilo futuro.",
         "Use ssl_session_tickets off ou faça rotação dos arquivos ssl_session_ticket_key.")),
    "edge-config-hsts-missing": (
        ("HSTS header missing", "The TLS server does not tell browsers to always use HTTPS.",
         "Add Strict-Transport-Security with max-age=31536000 and includeSubDomains, with always."),
        ("Cabeçalho HSTS ausente", "O servidor TLS não manda o navegador usar sempre HTTPS.",
         "Adicione Strict-Transport-Security com max-age=31536000 e includeSubDomains, com always.")),
    "edge-config-directory-listing": (
        ("Directory listing on", "autoindex shows the files of a directory to anyone who asks.",
         "Turn autoindex off unless the listing is meant to be public."),
        ("Listagem de diretório ligada", "O autoindex mostra os arquivos do diretório para qualquer um.",
         "Desligue o autoindex, a menos que a listagem deva ser pública.")),
}


def _entry(category, lang):
    if category in CATALOG:
        return CATALOG[category][0 if lang == "en" else 1]
    if category.startswith("scanner-"):
        tool = category.split("-", 1)[1]
        return ((f"{tool} finding", f"Imported from a {tool} export. Severity was not imported.", f"Follow {tool}'s guidance for the rule."),
                (f"Achado do {tool}", f"Importado de um export do {tool}. A gravidade não foi importada.", f"Siga a orientação do {tool} para a regra."))[0 if lang == "en" else 1]
    return (category, "", "")


CSS = """
:root{color-scheme:dark;--bg:#060807;--ink:#0b100d;--panel:#0e1511;--panel-2:#121c16;--line:#1c2a20;--line-2:#2a3d2f;
--text:#f3f6f4;--muted:#9fb2a6;--lime:#a3e635;--lime-2:#d9f99d;--cmd:#a4e3ff;--r:22px;
--mono:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);line-height:1.55;-webkit-font-smoothing:antialiased}
.wrap{width:min(1180px,100% - 40px);margin-inline:auto;padding:36px 0 64px}
h1,h2,h3,p{margin-top:0}h1{font-size:clamp(2.4rem,5vw,4rem);font-weight:600;letter-spacing:-.05em;line-height:1;margin-bottom:14px}
h2{font-size:clamp(1.5rem,2.6vw,2.1rem);font-weight:600;letter-spacing:-.04em;margin:52px 0 18px}
h3{font-size:1.05rem;font-weight:600;margin-bottom:6px}em{color:var(--lime);font-style:normal}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;color:var(--muted);margin-bottom:34px}
.brand b{color:var(--lime);font:700 1.1em var(--mono)}.meta{display:flex;flex-wrap:wrap;gap:8px 22px;color:var(--muted);font-size:.92rem}
.meta span b{color:var(--text);font-weight:500}.mono{font-family:var(--mono);font-size:.88em}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-top:34px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:22px}
.stat .n{font-size:clamp(2.2rem,4vw,3.2rem);font-weight:600;letter-spacing:-.05em;line-height:1}
.stat .l{color:var(--muted);font-size:.9rem;margin-top:8px}.stat.hero{background:linear-gradient(160deg,#16230f,var(--panel));border-color:var(--line-2)}
.stat.hero .n{color:var(--lime)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);padding:24px}
.stack{display:flex;height:18px;border-radius:999px;overflow:hidden;background:var(--panel-2);border:1px solid var(--line)}
.stack i{display:block;height:100%}.legend{display:flex;flex-wrap:wrap;gap:10px 20px;margin-top:14px;color:var(--muted);font-size:.9rem}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:7px;vertical-align:middle}
.chip{display:inline-block;padding:2px 10px;border-radius:999px;font-size:.78rem;font-weight:600;color:var(--ink);white-space:nowrap}
.chip.ghost{background:transparent;border:1px solid var(--line-2);color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:.93rem}th{color:var(--muted);font-weight:500;text-align:left;font-size:.82rem;letter-spacing:.02em}
th,td{padding:12px 10px;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.bar{height:8px;border-radius:999px;background:var(--panel-2);overflow:hidden;min-width:90px}.bar i{display:block;height:100%;background:var(--lime);border-radius:999px}
.first{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px}
.first .card .n{font-size:2rem;font-weight:600;letter-spacing:-.04em}.muted{color:var(--muted)}.small{font-size:.86rem}
details{background:var(--panel);border:1px solid var(--line);border-radius:var(--r);margin-bottom:12px}
summary{cursor:pointer;list-style:none;padding:18px 22px;display:flex;align-items:center;gap:12px;font-weight:600}
summary::-webkit-details-marker{display:none}summary .count{margin-left:auto;color:var(--muted);font-weight:500}
.item{border-top:1px solid var(--line);padding:16px 22px;display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.1fr);gap:8px 28px}
.item .loc{font-family:var(--mono);font-size:.84rem;color:var(--cmd);word-break:break-all}
.kv{font-size:.86rem;color:var(--muted)}.kv b{color:var(--text);font-weight:500}.fix{font-size:.88rem}
.fix b{color:var(--lime);font-weight:600}.warn{border:1px solid #5b4a12;background:#1d1906;color:#facc15;border-radius:16px;padding:14px 18px;margin-top:22px}
.compare{display:flex;gap:18px}.compare>div{flex:1;display:flex;flex-direction:column;align-items:center;text-align:center}
.compare .area{height:120px;width:70%;display:flex;align-items:flex-end}.compare .area span{display:block;width:100%;border-radius:12px 12px 4px 4px;background:var(--line-2)}
.compare .after .area span{background:var(--lime)}.compare .big{font-size:1.8rem;font-weight:600;margin-top:10px}
.foot{margin-top:56px;color:var(--muted);font-size:.84rem;border-top:1px solid var(--line);padding-top:20px}
@media (max-width:720px){.item{grid-template-columns:1fr}th.hide,td.hide{display:none}.stats{grid-template-columns:repeat(2,1fr)}.stat{padding:16px}.stat .n{font-size:2rem}.wrap{width:calc(100% - 28px)}}
@media print{:root{color-scheme:light;--bg:#fff;--panel:#fff;--panel-2:#eef2ef;--line:#d7dfd9;--line-2:#b9c6bc;--text:#0b100d;--muted:#4b5d52;--lime:#3f6212;--cmd:#1e3a8a}
.stat.hero{background:#f4faeb}details{break-inside:avoid}details:not([open]){display:block}.item{break-inside:avoid}}
"""


def _when(stamp):
    """2026-12-07T05:58:22Z -> 2026-12-07 05:58 UTC"""
    return f"{stamp[:10]} {stamp[11:16]} UTC" if isinstance(stamp, str) and len(stamp) >= 16 else str(stamp)


def _page(title, lang, body):
    return (f'<!DOCTYPE html>\n<html lang="{"pt-BR" if lang == "pt" else "en"}">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\n"
            '<meta name="referrer" content="no-referrer">\n'
            f"<title>{escape(title)} | Open Security Agent</title>\n<style>{CSS}</style>\n</head>\n"
            f'<body><main class="wrap">{body}</main></body>\n</html>\n')


def _chip(severity, t):
    return f'<span class="chip" style="background:{SEVERITY_COLOR[severity]}">{escape(t["sev"][severity])}</span>'


def _header(title, accent, target, lang, extra_meta):
    t = TEXT[lang]
    meta = [f'<span>{escape(t["target"])}: <b>{escape(str(target.get("name") or "—"))}</b></span>']
    if target.get("revision"):
        meta.append(f'<span>{escape(t["revision"])}: <b class="mono">{escape(str(target["revision"]))}</b></span>')
    if target.get("stacks"):
        meta.append(f'<span><b>{escape(" · ".join(target["stacks"][:8]))}</b></span>')
    meta.extend(extra_meta)
    return (f'<div class="brand"><b>›_</b> Open Security Agent</div>'
            f'<h1>{escape(title)} <em>{escape(accent)}</em></h1><div class="meta">{"".join(meta)}</div>')


def _stat(n, label, hero=False):
    return f'<div class="stat{" hero" if hero else ""}"><div class="n">{escape(str(n))}</div><div class="l">{escape(label)}</div></div>'


def _severity_bar(counts, t, keys=("critical", "high", "medium", "low", "unrated")):
    total = sum(counts.get(k, 0) for k in keys)
    parts = "".join(f'<i style="width:{100 * counts[k] / total:.2f}%;background:{SEVERITY_COLOR[k]}"></i>'
                    for k in keys if total and counts.get(k))
    legend = "".join(f'<span><span class="dot" style="background:{SEVERITY_COLOR[k]}"></span>{escape(t["sev"][k])} '
                     f'<b>{counts.get(k, 0)}</b></span>' for k in keys if counts.get(k) or k in ("high", "medium", "low"))
    return f'<div class="card"><div class="stack">{parts}</div><div class="legend">{legend}</div></div>'


def context_notes(item, lang):
    """[(label, text)] on what the finding's file or data library was taken to be; [] when nothing was inferred."""
    t = TEXT[lang]
    d = item.get("detail") or {}
    notes = []
    if d.get("context") in t["contexts"]:
        kind, _, rest = str(d.get("context_basis") or "").partition(": ")
        basis = t["context_basis"].get(kind, kind) + (f": {rest}" if rest else "")
        notes.append((t["context"], t["contexts"][d["context"]] + (f" ({basis})" if basis else "")))
    layer = d.get("data_layer") or {}
    if layer:
        names = ", ".join(layer.get("libraries") or [])
        special = {"unidentified": t["layer_unidentified"], "mongodb-syntax": t["layer_syntax"], "raw-sql-method": t["layer_raw"]}
        text = special.get(layer.get("basis"))
        notes.append((t["layer"], " · ".join(filter(None, [names, text])) or t["family"].get(layer.get("family"), "")))
    if d.get("confidence") == "needs-validation":
        notes.append((t["confidence"], t["needs_validation"]))
    return notes


def stack_summary(assessment, lang):
    """Lines on the data libraries seen and the sinks they ruled out; [] for an assessment that did not record them."""
    t = TEXT[lang]
    stack = assessment.get("stack")
    if stack is None:
        return []
    families = stack.get("families") or {}
    lines = [f'{t["data_layer"]}: ' + (" · ".join(f'{t["family"].get(k, k)}: {", ".join(v)}' for k, v in families.items())
                                       if families else t["data_layer_none"]) + "."]
    for category, entry in sorted((assessment.get("not_applicable") or {}).items()):
        reasons = "; ".join(f"{reason} ({count})" for reason, count in entry.get("reasons", {}).items()) if lang == "en" else ""
        examples = ", ".join(entry.get("examples", [])[:3])
        lines.append(f'{t["ruled_out"]}: {_entry(category, lang)[0]}. {t["candidates"]}: {entry["candidates"]}'
                     + (f" ({reasons})" if reasons else "") + (f' · {t["eg"]} {examples}' if examples else "") + ".")
    return lines


def _detail_rows(item, t, lang="en"):
    d = item.get("detail") or {}
    rows = []

    def add(label, value):
        if value not in (None, "", [], False):
            rows.append(f'<div class="kv">{escape(label)}: <b>{escape(str(value))}</b></div>')
    add(t["source"], d.get("source"))
    add(t["chain"], d.get("chain"))
    add(t["sanitized"], ", ".join(d.get("sanitizers") or []))
    add(t["sibling"], d.get("guarded_sibling"))
    add(t["occurrences"], d.get("occurrences"))
    add(t["bits"], d.get("bits"))
    add(t["rule"], d.get("rule"))
    add(t["field"], d.get("field"))
    add(t["observed"], d.get("observed"))
    add(t["signal"], d.get("signal"))
    add(t["check"], d.get("check"))
    add(t["component"], d.get("component"))
    for label, text in context_notes(item, lang):
        add(label, text)
    add(t["guidance"], d.get("guidance") if lang == "en" else None)
    return "".join(rows)


def _item(item, t, lang, badge=""):
    name, _, how = _entry(item["category"], lang)
    location = item.get("path") or "—"
    if item.get("line"):
        location = f"{location}:{item['line']}"
    cwe = f' <span class="chip ghost">{escape(item["cwe"])}</span>' if item.get("cwe") else ""
    subject = f'<div class="small muted">{escape(str(item["subject"]))}</div>' if item.get("subject") else ""
    return (f'<div class="item"><div>{_chip(item["severity"], t)} <b>{escape(name)}</b>{cwe}{badge}{subject}'
            f'<div class="loc">{escape(location)}</div></div>'
            f'<div>{_detail_rows(item, t, lang)}<div class="fix"><b>{escape(t["how_to_fix"])}:</b> {escape(how)}</div></div></div>')


def _grouped(items, t, lang, badge=None, open_levels=("critical", "high")):
    out = []
    for severity in sorted({i["severity"] for i in items}, key=SEVERITY_RANK.get):
        group = [i for i in items if i["severity"] == severity]
        rendered = "".join(_item(i, t, lang, badge(i) if badge else "") for i in group[:400])
        more = f'<div class="item muted small">+ {len(group) - 400}</div>' if len(group) > 400 else ""
        out.append(f'<details{" open" if severity in open_levels else ""}><summary>{_chip(severity, t)} '
                   f'{escape(t["sev"][severity])}<span class="count">{len(group)}</span></summary>{rendered}{more}</details>')
    return "".join(out) or f'<p class="muted">{escape(t["none"])}</p>'


def findings_report(assessment, lang="en"):
    """HTML report of every finding in one assessment."""
    t = TEXT[lang]
    s = assessment["summary"]
    sev = s["by_severity"]
    findings = assessment["findings"]
    actionable = [f for f in findings if f["severity"] != "info" and f.get("exception", {}).get("state") != "active"]
    meta = [f'<span>{escape(t["generated"])}: <b>{escape(_when(assessment["generated_at"]))}</b></span>',
            f'<span>{escape(t["version"])}: <b>{escape(assessment["tool_version"])}</b></span>']
    body = [_header(t["findings_title"], "", assessment["target"], lang, meta)]
    body.append('<div class="stats">' + _stat(s["actionable"], t["actionable"], hero=True)
                + _stat(sev["critical"] + sev["high"], t["high_plus"]) + _stat(s["files_with_findings"], t["files_affected"])
                + _stat(len(assessment.get("files", {})), t["files_scanned"]) + _stat(sev["info"], t["pqc"])
                + (_stat(s["accepted_risk"], t["accepted_risk"]) if s.get("accepted_risk") else "") + "</div>")
    body.append(f'<h2>{escape(t["severity_mix"])}</h2>' + _severity_bar(sev, t))

    categories = {}
    for f in actionable:
        row = categories.setdefault(f["category"], {"count": 0, "severity": f["severity"]})
        row["count"] += 1
        if SEVERITY_RANK[f["severity"]] < SEVERITY_RANK[row["severity"]]:
            row["severity"] = f["severity"]
    ranked = sorted(categories.items(), key=lambda kv: (SEVERITY_RANK[kv[1]["severity"]], -kv[1]["count"], kv[0]))
    if ranked:
        cards = []
        for category, row in ranked[:3]:
            name, what, how = _entry(category, lang)
            cards.append(f'<div class="card">{_chip(row["severity"], t)}<div class="n" style="margin-top:12px">{row["count"]}</div>'
                         f'<h3>{escape(name)}</h3><p class="muted small">{escape(what)}</p>'
                         f'<p class="fix"><b>{escape(t["how_to_fix"])}:</b> {escape(how)}</p></div>')
        body.append(f'<h2>{escape(t["fix_first"])}</h2><div class="first">{"".join(cards)}</div>')

    all_categories = {}
    for f in findings:
        row = all_categories.setdefault(f["category"], {"count": 0, "severity": f["severity"]})
        row["count"] += 1
        if SEVERITY_RANK[f["severity"]] < SEVERITY_RANK[row["severity"]]:
            row["severity"] = f["severity"]
    peak = max((r["count"] for r in all_categories.values()), default=1)
    rows = "".join(
        f'<tr><td><b>{escape(_entry(c, lang)[0])}</b></td><td>{_chip(r["severity"], t)}</td>'
        f'<td class="num">{r["count"]}</td><td class="hide"><div class="bar"><i style="width:{100 * r["count"] / peak:.1f}%"></i></div></td>'
        f'<td class="hide muted small">{escape(_entry(c, lang)[1])}</td></tr>'
        for c, r in sorted(all_categories.items(), key=lambda kv: (SEVERITY_RANK[kv[1]["severity"]], -kv[1]["count"])))
    if rows:
        body.append(f'<h2>{escape(t["by_category"])}</h2><div class="card"><table><thead><tr><th>{escape(t["category"])}</th>'
                    f'<th>{escape(t["severity"])}</th><th class="num">{escape(t["count"])}</th><th class="hide"></th>'
                    f'<th class="hide">{escape(t["meaning"])}</th></tr></thead><tbody>{rows}</tbody></table></div>')

    if s["top_files"]:
        peak = s["top_files"][0]["count"]
        rows = "".join(f'<tr><td class="mono">{escape(r["path"])}</td><td class="num">{r["count"]}</td>'
                       f'<td><div class="bar"><i style="width:{100 * r["count"] / peak:.1f}%"></i></div></td></tr>' for r in s["top_files"])
        body.append(f'<h2>{escape(t["top_files"])}</h2><div class="card"><table><tbody>{rows}</tbody></table></div>')

    rows = "".join(
        f'<tr><td class="mono">{escape(a["analyzer"])}</td><td class="num">{escape(str(a["files_scanned"] if a["files_scanned"] is not None else "—"))}</td>'
        f'<td class="num">{s["by_analyzer"].get(a["analyzer"], 0)}</td><td>{escape(t["yes"] if a["complete"] else t["no"])}</td></tr>'
        for a in assessment["analyzers"])
    body.append(f'<h2>{escape(t["coverage"])}</h2><div class="card"><table><thead><tr><th>{escape(t["analyzer"])}</th>'
                f'<th class="num">{escape(t["files_scanned"])}</th><th class="num">{escape(t["count"])}</th>'
                f'<th>{escape(t["complete"])}</th></tr></thead><tbody>{rows}</tbody></table></div>')
    stack = stack_summary(assessment, lang)
    if stack:
        ruled = "".join(f"<p>{escape(line)}</p>" for line in stack[1:])
        note = f'<p class="muted small">{escape(t["ruled_out_note"])}</p>' if ruled else ""
        body.append(f'<h2>{escape(t["data_layer_title"])}</h2><div class="card"><p>{escape(stack[0])}</p>{ruled}{note}</div>')

    def exception_badge(item):
        exception = item.get("exception")
        if not exception:
            return ""
        label = t["accepted_until"] if exception["state"] == "active" else t["exception_expired"]
        owner = f' · {escape(exception["owner"])}' if exception.get("owner") else ""
        return f' <span class="chip ghost">{escape(label)} {escape(exception["expires"])}{owner}</span>'

    body.append(f'<h2>{escape(t["all_findings"])}</h2>' + _grouped(findings, t, lang, badge=exception_badge))
    body.append(f'<div class="foot">{escape(t["basis"])}</div>')
    return _page(t["findings_title"], lang, "".join(body))


def fixes_report(comparison, lang="en"):
    """HTML report of every fix between two assessments."""
    t = TEXT[lang]
    c = comparison["counts"]
    meta = [f'<span>{escape(t["before"])}: <b>{escape(_when(comparison["before"]["generated_at"]))}</b>'
            + (f' <span class="mono">{escape(str(comparison["before"]["revision"]))}</span>' if comparison["before"].get("revision") else "") + "</span>",
            f'<span>{escape(t["after"])}: <b>{escape(_when(comparison["after"]["generated_at"]))}</b>'
            + (f' <span class="mono">{escape(str(comparison["after"]["revision"]))}</span>' if comparison["after"].get("revision") else "") + "</span>"]
    rate = comparison["fix_rate"]
    verification = comparison.get("verification") or {}
    body = [_header(t["fixes_title"], "", dict(comparison["target"], revision=None), lang, meta)]
    incomplete = comparison.get("incomplete_analyzers") or []
    limits = "; ".join(f'{row["part"] + " " if row.get("part") else ""}{row["analyzer"]} ({", ".join(row["limits_reached"]) or "limit"})'
                       for row in incomplete)
    for warning in comparison["warnings"]:
        if warning == "incomplete-scan" and incomplete:
            continue  # named per analyzer below
        body.append(f'<div class="warn">{escape(t["warnings"].get(warning, warning))}</div>')
    if rate is None and (verification.get("state") == "not-verifiable" or incomplete):
        why = limits or ", ".join(verification.get("reasons") or [])
        body.append(f'<div class="warn"><b>{escape(t["not_verifiable_why"])}</b>{": " + escape(why) if why else ""}. '
                    f'{escape(t["limit_hint"])}</div>')
    elif verification.get("state") == "partial":
        body.append(f'<div class="warn">{escape(t["partial_why"].format(comparable=verification["comparable"], total=verification["actionable_before"]))}: '
                    f'{escape(limits)}. {escape(t["limit_hint"])}</div>')
    rate_label = f"{rate:g}%" if rate is not None else (t["not_verifiable"] if verification.get("actionable_before") else "—")
    still_open = c.get("still_open_actionable", c["still_open"])
    new_count = c.get("new_actionable", c["new"])
    combined = comparison.get("combined")
    if combined:
        combined_label = f'{combined["fix_rate"]:g}%' if combined["fix_rate"] is not None else "—"
        body.append('<div class="stats">' + _stat(combined_label, t["combined_rate"], hero=True)
                    + _stat(combined["verified_by_analyzers"], t["verified_by_analyzers"])
                    + _stat(combined["attested_by_reviewer"], t["attested_by_reviewer"])
                    + _stat(combined["open"], t["still_open"])
                    + _stat(combined["accepted_by_owner"], t["accepted_by_owner"]) + "</div>")
        if combined["attested_without_evidence"]:
            body.append(f'<div class="warn">{escape(t["manual_no_evidence"].format(n=combined["attested_without_evidence"]))}</div>')
    body.append('<div class="stats">' + _stat(rate_label, t["fix_rate"], hero=not combined)
                + _stat(c["fixed"], t["fixed"]) + _stat(still_open, t["still_open"]) + _stat(new_count, t["new"])
                + _stat(comparison["files_changed"], t["files_changed"]) + "</div>")

    before, after = comparison["before"]["actionable"], comparison["after"]["actionable"]
    peak = max(before, after, 1)
    body.append(f'<h2>{escape(t["before"])} → {escape(t["after"])}</h2><div class="card"><div class="compare">'
                f'<div><div class="area"><span style="height:{max(4, 120 * before / peak):.0f}px"></span></div><div class="big">{before}</div>'
                f'<div class="muted small">{escape(t["before"])} · {escape(t["actionable_short"])}</div></div>'
                f'<div class="after"><div class="area"><span style="height:{max(4, 120 * after / peak):.0f}px"></span></div><div class="big">{after}</div>'
                f'<div class="muted small">{escape(t["after"])} · {escape(t["actionable_short"])}</div></div></div></div>')

    sev = comparison["by_severity"]
    rows = []
    for k in ("critical", "high", "medium", "low", "unrated", "info"):
        if not (sev["before"][k] or sev["new"][k]):
            continue
        share = 100 * sev["fixed"][k] / sev["before"][k] if sev["before"][k] else 0
        rows.append(f'<tr><td>{_chip(k, t)}</td><td class="num">{sev["before"][k]}</td><td class="num">{sev["fixed"][k]}</td>'
                    f'<td class="num">{sev["open"][k]}</td><td class="num">{sev["new"][k]}</td>'
                    f'<td class="hide"><div class="bar"><i style="width:{share:.1f}%"></i></div><div class="muted small">{share:.0f}% {escape(t["fixed"].lower())}</div></td></tr>')
    head = (f'<thead><tr><th></th><th class="num">{escape(t["before"])}</th><th class="num">{escape(t["fixed"])}</th>'
            f'<th class="num">{escape(t["still_open"])}</th><th class="num">{escape(t["new"])}</th><th class="hide"></th></tr></thead>')
    body.append(f'<h2>{escape(t["progress"])}</h2><div class="card"><table>{head}<tbody>{"".join(rows)}</tbody></table></div>')

    rows = []
    for category, r in comparison["by_category"].items():
        share = 100 * r["fixed"] / r["before"] if r["before"] else 0
        rows.append(f'<tr><td><b>{escape(_entry(category, lang)[0])}</b></td><td class="num">{r["before"]}</td><td class="num">{r["fixed"]}</td>'
                    f'<td class="num">{r["open"]}</td><td class="num">{r["new"]}</td>'
                    f'<td class="hide"><div class="bar"><i style="width:{share:.1f}%"></i></div></td></tr>')
    if rows:
        head = head.replace("<th></th>", f'<th>{escape(t["category"])}</th>', 1)
        body.append(f'<h2>{escape(t["by_category"])}</h2><div class="card"><table>{head}<tbody>{"".join(rows)}</tbody></table></div>')

    def evidence(item):
        return f' <span class="chip ghost">{escape(t["evidence"].get(item.get("fix_evidence"), ""))}</span>' if item.get("fix_evidence") else ""
    body.append(f'<h2>{escape(t["fixed_list"])} <span class="muted">({c["fixed"]})</span></h2>' + _grouped(comparison["fixed"], t, lang, evidence, ("critical", "high", "medium")))
    if comparison["fixed_unverified"]:
        body.append(f'<h2>{escape(t["unverified"])} <span class="muted">({c["fixed_unverified"]})</span></h2>'
                    f'<p class="muted">{escape(t["unverified_note"])}</p>' + _grouped(comparison["fixed_unverified"], t, lang, evidence, ()))
    body.append(f'<h2>{escape(t["open_list"])} <span class="muted">({c["still_open"]})</span></h2>' + _grouped(comparison["still_open"], t, lang))
    body.append(f'<h2>{escape(t["new_list"])} <span class="muted">({c["new"]})</span></h2>' + _grouped(comparison["new"], t, lang))
    manual = comparison.get("manual")
    if manual:
        order = {"fixed": 0, "open": 1, "accepted": 2, "wont-fix": 3}
        rank = {k: i for i, k in enumerate(("critical", "high", "medium", "low", "info", "unrated"))}
        rows = []
        for item in sorted(manual["findings"], key=lambda f: (order.get(f["status"], 9), rank.get(f["severity"], 9), f["id"])):
            where = f'{item["path"]}{":" + str(item["line"]) if item.get("line") else ""}' if item.get("path") else ""
            rows.append(f'<tr><td class="mono">{escape(item["id"])}</td><td>{_chip(item["severity"], t)}</td>'
                        f'<td>{escape(t.get("status_" + item["status"], item["status"]))}</td>'
                        f'<td><b>{escape(item["title"])}</b>' + (f'<div class="muted small mono">{escape(where)}</div>' if where else "")
                        + f'</td><td class="small">{escape(item.get("evidence") or "—")}</td></tr>')
        body.append(f'<h2>{escape(t["manual_title"])} <span class="muted">({manual["total"]})</span></h2>'
                    f'<p class="muted">{escape(t["manual_note"])}</p><div class="card"><table><thead><tr><th>ID</th><th></th>'
                    f'<th></th><th></th><th>{escape(t["evidence_col"])}</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>')
    body.append(f'<div class="foot">{escape(t["fix_basis"])} {escape(t["basis"])}</div>')
    return _page(t["fixes_title"], lang, "".join(body))
