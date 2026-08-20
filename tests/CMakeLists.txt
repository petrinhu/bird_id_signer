# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Suíte de testes (gtest/gmock via FetchContent).
#
#   placeholder_test.cpp   — smoke do wiring gtest + nlohmann/json (F1).
#   secure_string_test.cpp — Q1: SecureString (shared / ADR-006).
#   redactor_test.cpp      — Q1: Redactor (platform / ADR-006).
#   session_store_test.cpp — Q1: contrato ISecretStore + expires_at (ADR-006).
#                            (nome evita o *secret*/*token* do .gitignore — ACHADO-G1)
#   http_client_test.cpp        — Q2: CurlHttpClient REAL (Foundation / F2, F2b, S2).
#   fake_http_client_test.cpp   — Q5b: contrato do test double FakeHttpClient — captura
#                                 do stop_token (Call::stop) p/ asseverar a propagação
#                                 do cancelamento cooperativo (ACHADO-Q2-FAKE-1/ADR-004).
#   bird_id_gateway_test.cpp    — Q2: BirdIdGateway REAL via FakeHttpClient/FakeSecretStore (A2).
#   cess_gateway_test.cpp       — Q2: CessGateway REAL via FakeHttpClient (A3, C1).
#   domain_models_test.cpp      — Q3: modelos de domínio Back + FakeClock (A1/ADR-005/006).
#   json_serialization_test.cpp — Q3: bids::json parse defensivo + round-trip (F3/ADR-003).
#   json_utils_test.cpp         — S5(b): parse JSON defensivo CONSOLIDADO (F3/ADR-006):
#                                 teto de tamanho do payload e do valor string
#                                 (anti-DoS), robustez adversarial (aninhamento
#                                 profundo, NUL/binario) — nunca crasha nem vaza.
#   signature_settings_test.cpp — G9: construtor PURO das opções de assinatura
#                                 visível (Back / center-bottom / clamp / ADR-013).
#   pdf_view_geometry_test.cpp  — G12: geometria PURA do viewer (Back / ADR-012):
#                                 zoom fit/in/out, conversao viewport<->PDF (eixo
#                                 y invertido), drag da rubrica -> sign_x/y, clamp.
#   certificate_selection_test.cpp — G5: logica PURA do dropdown de certificado
#                                 (Back): montar opcoes de A5, selecionar, formatar
#                                 subtitulo CN/validade, parser de PEM injetavel.
#   sign_flow_contracts_test.cpp — F2: contratos de entrada/evento do I1 (Mid):
#                                 SignFlowRequest move-only, ProgressEvent sem
#                                 segredo, SignFlowResult (ADR-001/006).
#   sign_orchestrator_test.cpp  — F3/F4: esqueleto + etapa de auth da SAGA do I1
#                                 (Mid), com fakes (F4b) e FakeClock — sem rede.
#   login_logic_test.cpp        — G2: lógica pura da LoginView (Front) extraída
#                                 p/ ui/login_logic.h — resolve_credential +
#                                 is_pending_status, via FakeSecretStore (F4b).
#   sign_flow_ui_logic_test.cpp — G7: lógica pura do disparo do fluxo pela UI
#                                 (ui/sign_flow_ui_logic.h) — tipo por extensão
#                                 (ADR-013), montagem do SignFlowRequest move-only
#                                 (ReusableSession/ADR-006/008), resumo do
#                                 resultado e apresentação do erro (sanitizado).
#   t1_config_test.cpp          — T1: lógica PURA de config/pré-condição do harness
#                                 de integração (tests/t1_config.h) — parse das env
#                                 (presente/ausente/vazia=ausente), defaults de URL/
#                                 doc, "o que falta" sem vazar valor (ADR-006), CAINFO/
#                                 doc ilegível, OTP por stdin. HERMÉTICO (env/disco
#                                 injetados); o corpo de REDE vive em
#                                 t1_integration_test.cpp (alvo/label separados).
#
# Linka as libs por camada que estão sob teste:
#   bird_id_signer_shared    → SecureString.
#   bird_id_signer_platform  → Redactor, CurlHttpClient, BirdIdGateway, CessGateway,
#                              json_utils.h (e propaga o include de "redactor.h" +
#                              ${CMAKE_SOURCE_DIR}/src p/ "shared/", "core/",
#                              "platform/test_doubles/").
#   bird_id_signer_core      → interfaces (i_*.h) + models (oauth_token.h, etc.).
# GTest::gmock entra pelos matchers (HasSubstr / Not / EXPECT_THAT) de vários testes.

add_executable(bird_id_signer_tests
    placeholder_test.cpp
    secure_string_test.cpp
    redactor_test.cpp
    session_store_test.cpp
    http_client_test.cpp
    fake_http_client_test.cpp
    bird_id_gateway_test.cpp
    cess_gateway_test.cpp
    domain_models_test.cpp
    json_serialization_test.cpp
    json_utils_test.cpp
    signature_settings_test.cpp
    pdf_view_geometry_test.cpp
    certificate_selection_test.cpp
    sign_flow_contracts_test.cpp
    sign_orchestrator_test.cpp
    sign_flow_runner_test.cpp
    login_logic_test.cpp
    sign_flow_ui_logic_test.cpp
    t1_config_test.cpp
)

target_link_libraries(bird_id_signer_tests PRIVATE
    GTest::gtest_main
    GTest::gmock
    nlohmann_json::nlohmann_json
    bird_id_signer_shared
    bird_id_signer_platform
    bird_id_signer_core
    bird_id_signer_app
)

# Q5c (ACHADO-Q3-3) — caminho ABSOLUTO das fixtures de teste resolvido em
# configure-time. tests/fixture_loader.h lê tests/fixtures/*.json por aqui (single
# source of truth), sem depender do cwd do runner: gtest_discover_tests não garante
# que o ctest rode a partir da raiz do repo, e o path absoluto vale no build local
# E no CI. Aspas duplas no valor para que o C++ veja um literal de string.
target_compile_definitions(bird_id_signer_tests PRIVATE
    BIDS_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
)

include(GoogleTest)
gtest_discover_tests(bird_id_signer_tests)

# ===========================================================================
# Q5d (ACHADO-Q2-HTTP-1) — IT de TLS ponta-a-ponta, em ALVO E LABEL SEPARADOS
# ===========================================================================
#
# tls_integration_test.cpp exercita o CurlHttpClient REAL contra servidores TLS
# do badssl.com: cert invalido DEVE falhar (prova VERIFYPEER=1/VERIFYHOST=2 sem
# toggle — ADR-006); cert valido DEVE conectar. E teste de REDE.
#
# Vive num executavel SEPARADO (bird_id_tls_it) para receber o label CTest
# "network" SEM contaminar os 466 testes hermeticos (gtest_discover_tests aplica
# PROPERTIES a todos os testes do alvo). Assim:
#   - conjunto hermetico local:  ctest -LE network   (exclui rede; 466/466 offline)
#   - IT de rede (CI):           ctest -L  network   (so este alvo) + BIDS_TLS_IT=1
# Defesa dupla: alem do label, cada caso faz GTEST_SKIP() sem BIDS_TLS_IT — entao
# rodar este alvo sem filtro offline PULA (nao quebra).
add_executable(bird_id_tls_it
    tls_integration_test.cpp
)
target_link_libraries(bird_id_tls_it PRIVATE
    GTest::gtest_main
    bird_id_signer_shared
    bird_id_signer_platform
    bird_id_signer_core
)
# PROPERTIES LABELS aplica o rotulo "network" a TODOS os testes descobertos neste
# alvo (que sao so os de TLS) — e o que permite o filtro -L/-LE acima.
gtest_discover_tests(bird_id_tls_it PROPERTIES LABELS "network")

# ===========================================================================
# T1 — HARNESS DE INTEGRACAO EM HOMOLOGACAO, em ALVO E LABEL SEPARADOS
# ===========================================================================
#
# t1_integration_test.cpp roda o fluxo de assinatura REAL ponta-a-ponta contra
# Bird-ID (apihom.birdid.com.br) + CESS (cess.lab.vaultid.com.br), SEM mocks,
# reportando passo a passo (valida o CONTRATO: anomalia CESS 201, polling do
# prepared_hash, header de auth, juncao, download). E teste de REDE + credencial
# viva.
#
# Vive num executavel SEPARADO (bird_id_t1_it) para receber o label CTest
# "homolog" SEM contaminar a suite hermetica (gtest_discover_tests aplica
# PROPERTIES a todos os testes do alvo). Assim:
#   - conjunto hermetico:  ctest -LE network -LE homolog   (499 + config, offline)
#   - IT de homologacao:   ctest -L  homolog               (so este alvo) + BIDS_T1_IT=1
# Defesa dupla: alem do label, o caso faz GTEST_SKIP() sem BIDS_T1_IT (e tambem se
# faltar credencial/CAINFO) — rodar o alvo sem a env / offline PULA, nao quebra.
#
# Caminho primario de uso: o lider roda scripts/run_t1.sh (seta BIDS_T1_IT=1 e
# documenta as env vars). NAO entra no gate do CI (o runner global nao alcanca a
# VaultID interna); ha um job MANUAL documentado em docs (job manual; CI pendente de porte).
#
# Linka platform (gateways/http/redactor/logger) + core (tipos de dominio) +
# shared (SecureString). NAO precisa de app: o harness orquestra os gateways
# diretamente (granularidade total p/ reportar cada passo). Precisa de
# BIDS_FIXTURES_DIR para resolver o PDF de teste default (tests/fixtures/t1_sample.pdf).
add_executable(bird_id_t1_it
    t1_integration_test.cpp
)
target_link_libraries(bird_id_t1_it PRIVATE
    GTest::gtest_main
    bird_id_signer_shared
    bird_id_signer_platform
    bird_id_signer_core
)
target_compile_definitions(bird_id_t1_it PRIVATE
    BIDS_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
)
# Rotula TODOS os testes deste alvo (so o do T1) como "homolog" — filtro -L/-LE.
gtest_discover_tests(bird_id_t1_it PROPERTIES LABELS "homolog")
