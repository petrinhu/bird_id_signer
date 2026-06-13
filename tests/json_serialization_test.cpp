// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Q3 — JSON: parse defensivo (bids::json, F3) + round-trip nlohmann (ADR-003).
//
// A camada bids::json (src/platform/json_utils.h) é a fronteira fail-secure
// entre os payloads crus (Bird-ID / CESS) e o domínio. Todo gateway parseia por
// aqui (bird_id_gateway.cpp, cess_gateway.cpp) e o MainWindow lê o expires_at do
// token por aqui. Estes testes travam o CONTRATO defensivo declarado no header:
//   - parse_safe: JSON malformado/truncado vira ERRO (std::expected), JAMAIS
//     exceção que escapa;
//   - get_*: campo ausente OU tipo errado => erro (sem default silencioso);
//   - get_int: rejeita float e bool (sem coerção 3.9 -> 3); aceita signed/unsigned;
//   - get_opt_*: ausente OU null => nullopt (legítimo); presente+tipo-errado => erro;
//   - mensagens de erro NUNCA carregam o VALOR do campo (só a chave/tipo —
//     defesa de log, ADR-006).
//
// Os payloads válidos abaixo replicam fielmente as fixtures de tests/fixtures/
// (token_response, signature_response, transaction_response,
// get_transaction_prepared, join_response). São INLINE de propósito: (1) não há
// macro de path de fixtures no build atual (ver ACHADO-Q3-3); (2) inline é
// robusto a cwd; (3) tokens/hashes aqui são PSEUDO-valores de teste, cobertos
// pela Allowlist do gitleaks (tests/*_test.cpp).
//
// NOTA DE ESCOPO: o parse de DOMÍNIO dos gateways (montar PwdAuthorizeResponse,
// TransactionStatus, etc. a partir do body) é exercitado pela suíte dos gateways
// (outro agente). AQUI o foco é o contrato dos PRIMITIVOS bids::json::* que toda
// essa montagem usa — onde mora o fail-secure.

#include <expected>
#include <optional>
#include <string>
#include <string_view>

#include <gtest/gtest.h>

#include <nlohmann/json.hpp>

#include "platform/json_utils.h"

namespace {

namespace J = bids::json;
using nlohmann::json;

// ---------------------------------------------------------------------------
// Cópias inline das fixtures válidas (tests/fixtures/*.json). Servem de entrada
// "feliz" para parse + extração; pseudo-valores (gitleaks Allowlist 4).
// ---------------------------------------------------------------------------
constexpr std::string_view kFixtureToken = R"({
  "access_token": "test_access_token_abc123",
  "expires_in": 259200,
  "token_type": "bearer",
  "scope": "signature_session",
  "provider": "SOLUTIHOM",
  "Authorization": "VCSchema dGVzdA=="
})";

constexpr std::string_view kFixtureSignature = R"({
  "certificate_alias": "CERTIFICADO TESTE:12345678900",
  "signatures": [{ "id": "doc-1", "raw_signature": "dGVzdHNpZ25hdHVyZWJhc2U2NA==" }]
})";

constexpr std::string_view kFixtureTransaction = R"({
  "tcn": "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74",
  "certificate_alias": "CERTIFICADO TESTE:12345678900"
})";

constexpr std::string_view kFixtureGetPrepared = R"({
  "tcn": "3d7a7ab3-4a3f-a0c8-74a1-6b02ae251f74",
  "status": 200,
  "eot": true,
  "documents": [{
    "id": 0,
    "original_file_name": "test.pdf",
    "status": "PENDING",
    "prepared_hash": "aabbccdd11223344556677889900aabb",
    "prepared_checksum": "sha256:fixture",
    "result": "",
    "lifetime": 86400
  }]
})";

// ===========================================================================
// parse_safe — malformado/truncado vira erro, NUNCA exceção que escapa
// ===========================================================================

TEST(ParseSafe, JsonValidoRetornaObjeto) {
    // arrange / act
    const auto r = J::parse_safe(kFixtureTransaction);

    // assert
    ASSERT_TRUE(r.has_value());
    EXPECT_TRUE(r->is_object());
}

TEST(ParseSafe, JsonTruncadoRetornaErroSemLancar) {
    // O payload chega cortado (conexão interrompida): deve virar erro, não throw.
    // arrange
    constexpr std::string_view truncado = R"({"tcn": "3d7a7ab3", "status": )";

    // act
    const auto r = J::parse_safe(truncado);  // se lançar, o teste falha por crash

    // assert
    ASSERT_FALSE(r.has_value());
    EXPECT_FALSE(r.error().empty());
}

TEST(ParseSafe, LixoNaoJsonRetornaErro) {
    // arrange
    constexpr std::string_view lixo = "<html>504 Gateway Timeout</html>";

    // act
    const auto r = J::parse_safe(lixo);

    // assert
    EXPECT_FALSE(r.has_value());
}

TEST(ParseSafe, StringVaziaRetornaErro) {
    // Boundary: corpo vazio (ex.: 204 ou resposta sem body) não é JSON válido.
    // act
    const auto r = J::parse_safe(std::string_view{""});

    // assert
    EXPECT_FALSE(r.has_value());
}

TEST(ParseSafe, ChavesDuplicadasNaoLancaUltimaPrevalece) {
    // nlohmann mantém a última chave em duplicatas; o importante p/ fail-secure é
    // NÃO lançar e ser determinístico. Trava esse comportamento observável.
    // arrange
    constexpr std::string_view dup = R"({"status": 200, "status": 500})";

    // act
    const auto r = J::parse_safe(dup);

    // assert
    ASSERT_TRUE(r.has_value());
    const auto s = J::get_int(*r, "status");
    ASSERT_TRUE(s.has_value());
    EXPECT_EQ(*s, 500);  // última prevalece (comportamento nlohmann)
}

TEST(ParseSafe, ArrayNoTopoEhJsonValidoMasNaoObjeto) {
    // Um array no topo parseia (é JSON válido), mas get_string/get_int nele
    // devem falhar como "campo ausente" — defesa: payload com forma inesperada.
    // arrange
    constexpr std::string_view arr = R"([1, 2, 3])";

    // act
    const auto r = J::parse_safe(arr);

    // assert
    ASSERT_TRUE(r.has_value());
    EXPECT_TRUE(r->is_array());
    EXPECT_FALSE(J::get_string(*r, "qualquer").has_value());  // ausente em array
}

// ===========================================================================
// get_string — presença + tipo string; ausência e tipo errado = erro
// ===========================================================================

TEST(GetString, ExtraiCampoStringPresente) {
    // arrange
    const auto j = J::parse_safe(kFixtureToken);
    ASSERT_TRUE(j.has_value());

    // act
    const auto v = J::get_string(*j, "access_token");

    // assert
    ASSERT_TRUE(v.has_value());
    EXPECT_EQ(*v, "test_access_token_abc123");
}

TEST(GetString, CampoAusenteRetornaErroDeAusencia) {
    // arrange
    const auto j = J::parse_safe(kFixtureTransaction);
    ASSERT_TRUE(j.has_value());

    // act
    const auto v = J::get_string(*j, "nao_existe");

    // assert
    ASSERT_FALSE(v.has_value());
    EXPECT_NE(v.error().find("ausente"), std::string::npos);
    EXPECT_NE(v.error().find("nao_existe"), std::string::npos);  // chave no diagnóstico
}

TEST(GetString, CampoComTipoErradoRetornaErroDeTipo) {
    // expires_in é número; pedi-lo como string deve falhar (fail-secure).
    // arrange
    const auto j = J::parse_safe(kFixtureToken);
    ASSERT_TRUE(j.has_value());

    // act
    const auto v = J::get_string(*j, "expires_in");

    // assert
    ASSERT_FALSE(v.has_value());
    EXPECT_NE(v.error().find("string"), std::string::npos);  // tipo esperado citado
}

TEST(GetString, NumeroNaoEhCoagidoParaString) {
    // Sem coerção silenciosa: 259200 não vira "259200".
    // arrange
    const json j = {{"x", 259200}};

    // act / assert
    EXPECT_FALSE(J::get_string(j, "x").has_value());
}

// ===========================================================================
// get_int — aceita inteiro (signed/unsigned); rejeita float, bool, string
// ===========================================================================

TEST(GetInt, ExtraiInteiroPresente) {
    // O caminho real do badge de sessão (MainWindow lê expires_at via get_int).
    // arrange
    const json j = {{"expires_at", 1893456000}};

    // act
    const auto v = J::get_int(j, "expires_at");

    // assert
    ASSERT_TRUE(v.has_value());
    EXPECT_EQ(*v, 1893456000);
}

TEST(GetInt, RejeitaFloatSemTruncarSilenciosamente) {
    // Contrato (json_utils.h): is_number_integer rejeita float — evita 3.9 -> 3.
    // arrange
    const json j = {{"x", 3.9}};

    // act
    const auto v = J::get_int(j, "x");

    // assert
    ASSERT_FALSE(v.has_value());
    EXPECT_NE(v.error().find("inteiro"), std::string::npos);
}

TEST(GetInt, RejeitaBooleano) {
    // Em nlohmann, bool NÃO é number; get_int deve recusá-lo.
    // arrange
    const json j = {{"x", true}};

    // act / assert
    EXPECT_FALSE(J::get_int(j, "x").has_value());
}

TEST(GetInt, RejeitaStringNumerica) {
    // "200" é string, não inteiro: sem coerção.
    // arrange
    const json j = {{"x", "200"}};

    // act / assert
    EXPECT_FALSE(J::get_int(j, "x").has_value());
}

TEST(GetInt, AceitaZeroENegativo) {
    // Boundary/equivalence: zero e negativos são inteiros válidos.
    // arrange
    const json j = {{"zero", 0}, {"neg", -1}};

    // act
    const auto z = J::get_int(j, "zero");
    const auto n = J::get_int(j, "neg");

    // assert
    ASSERT_TRUE(z.has_value());
    ASSERT_TRUE(n.has_value());
    EXPECT_EQ(*z, 0);
    EXPECT_EQ(*n, -1);
}

TEST(GetInt, AceitaInteiroSemSinalGrandeDentroDeIntRange) {
    // status/lifetime do CESS chegam sem sinal; dentro do range de int devem
    // ser lidos (is_number_integer cobre unsigned).
    // arrange
    const json j = {{"lifetime", 86400u}};

    // act
    const auto v = J::get_int(j, "lifetime");

    // assert
    ASSERT_TRUE(v.has_value());
    EXPECT_EQ(*v, 86400);
}

// ===========================================================================
// get_bool — só boolean; rejeita 0/1 numérico e string
// ===========================================================================

TEST(GetBool, ExtraiBooleanPresente) {
    // eot do CESS é booleano (ver fixture get_transaction_prepared).
    // arrange
    const auto j = J::parse_safe(kFixtureGetPrepared);
    ASSERT_TRUE(j.has_value());

    // act
    const auto v = J::get_bool(*j, "eot");

    // assert
    ASSERT_TRUE(v.has_value());
    EXPECT_TRUE(*v);
}

TEST(GetBool, RejeitaInteiroComoBool) {
    // 1 não é true para o contrato — evita aceitar "verdade numérica" ambígua.
    // arrange
    const json j = {{"flag", 1}};

    // act / assert
    EXPECT_FALSE(J::get_bool(j, "flag").has_value());
}

TEST(GetBool, RejeitaStringComoBool) {
    // arrange
    const json j = {{"flag", "true"}};

    // act / assert
    EXPECT_FALSE(J::get_bool(j, "flag").has_value());
}

// ===========================================================================
// get_array / get_object — forma do contêiner é verificada
// ===========================================================================

TEST(GetArray, ExtraiArrayPresente) {
    // signatures[] é array (fixture signature_response).
    // arrange
    const auto j = J::parse_safe(kFixtureSignature);
    ASSERT_TRUE(j.has_value());

    // act
    const auto arr = J::get_array(*j, "signatures");

    // assert
    ASSERT_TRUE(arr.has_value());
    ASSERT_TRUE(arr->is_array());
    ASSERT_EQ(arr->size(), 1u);
    // o item interno ainda é navegável pelos mesmos primitivos
    const auto raw = J::get_string((*arr)[0], "raw_signature");
    ASSERT_TRUE(raw.has_value());
    EXPECT_EQ(*raw, "dGVzdHNpZ25hdHVyZWJhc2U2NA==");
}

TEST(GetArray, ObjetoNoLugarDeArrayRetornaErroDeTipo) {
    // Defesa contra contrato quebrado: campo que deveria ser array veio objeto.
    // arrange
    const json j = {{"signatures", {{"id", "doc-1"}}}};  // objeto, não array

    // act
    const auto arr = J::get_array(j, "signatures");

    // assert
    ASSERT_FALSE(arr.has_value());
    EXPECT_NE(arr.error().find("array"), std::string::npos);
}

TEST(GetObject, ExtraiObjetoEArrayNoLugarDeObjetoFalha) {
    // arrange
    const json j = {{"detail", {{"status", true}}}, {"lista", json::array({1, 2})}};

    // act
    const auto obj = J::get_object(j, "detail");
    const auto naoObj = J::get_object(j, "lista");

    // assert
    ASSERT_TRUE(obj.has_value());
    EXPECT_TRUE(obj->is_object());
    ASSERT_FALSE(naoObj.has_value());
    EXPECT_NE(naoObj.error().find("objeto"), std::string::npos);
}

// ===========================================================================
// get_opt_string — ausente OU null => nullopt; presente+tipo-errado => erro
// ===========================================================================

TEST(GetOptString, CampoPresenteDevolveValor) {
    // arrange
    const auto j = J::parse_safe(kFixtureToken);
    ASSERT_TRUE(j.has_value());

    // act
    const auto v = J::get_opt_string(*j, "provider");

    // assert — expected<optional<string>>: sucesso COM valor
    ASSERT_TRUE(v.has_value());
    ASSERT_TRUE(v->has_value());
    EXPECT_EQ(**v, "SOLUTIHOM");
}

TEST(GetOptString, CampoAusenteEhNulloptLegitimoNaoErro) {
    // Contrato: ausência de campo OPCIONAL é legítima => nullopt, NÃO erro.
    // arrange
    const auto j = J::parse_safe(kFixtureTransaction);
    ASSERT_TRUE(j.has_value());

    // act
    const auto v = J::get_opt_string(*j, "provider");  // não existe nessa fixture

    // assert — sucesso, porém vazio (nullopt)
    ASSERT_TRUE(v.has_value());
    EXPECT_FALSE(v->has_value());
}

TEST(GetOptString, NullExplicitoEhTratadoComoAusente) {
    // Contrato (json_utils.h): `null` explícito == ausência (nullopt). O servidor
    // mandar null e o campo não existir são equivalentes para o caller.
    // arrange
    const json j = {{"provider", nullptr}};

    // act
    const auto v = J::get_opt_string(j, "provider");

    // assert
    ASSERT_TRUE(v.has_value());
    EXPECT_FALSE(v->has_value());
}

TEST(GetOptString, PresenteComTipoErradoEhErroNaoNullopt) {
    // Um campo opcional PRESENTE mas malformado (número onde se espera string) é
    // sinal de contrato quebrado => erro (não engole como nullopt).
    // arrange
    const json j = {{"provider", 123}};

    // act
    const auto v = J::get_opt_string(j, "provider");

    // assert
    ASSERT_FALSE(v.has_value());
    EXPECT_NE(v.error().find("string"), std::string::npos);
}

// ===========================================================================
// Round-trip nlohmann (ADR-003) — serializa → desserializa preserva
// ===========================================================================
//
// Os gateways CONSTROEM payloads de request com nlohmann (ex.: cess_gateway monta
// o create_transaction). Round-trip garante que o que sobe e volta é idêntico —
// e exercita a costura dump()/parse() sobre os mesmos primitivos de leitura.

TEST(RoundTrip, ObjetoSerializadoReparseiaIdentico) {
    // arrange — formato do create_transaction (CLAUDE.md / cess_gateway)
    const json original = {
        {"certificate_alias", "CERTIFICADO TESTE:12345678900"},
        {"type", "PDFSignature"},
        {"hash_algorithm", "SHA256"},
        {"mode", "async"},
        {"policy", "AD_RB"},
        {"auto_fix_document", true},
        {"return_signature", false},
    };

    // act
    const std::string dumped = original.dump();
    const auto reparsed = J::parse_safe(dumped);

    // assert
    ASSERT_TRUE(reparsed.has_value());
    EXPECT_EQ(*reparsed, original);
    // e os primitivos de leitura recuperam os campos com tipo correto
    EXPECT_EQ(*J::get_string(*reparsed, "policy"), "AD_RB");
    EXPECT_TRUE(*J::get_bool(*reparsed, "auto_fix_document"));
    EXPECT_FALSE(*J::get_bool(*reparsed, "return_signature"));
}

TEST(RoundTrip, ValoresPreservamTipoAposSerializar) {
    // Garante que int continua int e bool continua bool após dump()/parse() —
    // get_int/get_bool não devem passar a falhar por mudança de tipo no trânsito.
    // arrange
    const json original = {{"expires_in", 259200}, {"eot", true}};

    // act
    const auto rt = J::parse_safe(original.dump());

    // assert
    ASSERT_TRUE(rt.has_value());
    const auto exp = J::get_int(*rt, "expires_in");
    const auto eot = J::get_bool(*rt, "eot");
    ASSERT_TRUE(exp.has_value());
    ASSERT_TRUE(eot.has_value());
    EXPECT_EQ(*exp, 259200);
    EXPECT_TRUE(*eot);
}

TEST(RoundTrip, UnicodeEAcentosSobrevivemAoRoundTrip) {
    // location/reason do signature_settings podem ter acento (ADR-013, pt-br).
    // UTF-8 deve sobreviver a dump()/parse() sem corromper.
    // arrange
    const json original = {
        {"location", "São Paulo, SP"},
        {"reason", "Aprovação do documento médico — assinatura"},
    };

    // act
    const auto rt = J::parse_safe(original.dump());

    // assert
    ASSERT_TRUE(rt.has_value());
    EXPECT_EQ(*J::get_string(*rt, "location"), "São Paulo, SP");
    EXPECT_EQ(*J::get_string(*rt, "reason"),
              "Aprovação do documento médico — assinatura");
}

// ===========================================================================
// Fail-secure de log — a mensagem de erro NUNCA carrega o VALOR do campo
// ===========================================================================
//
// ADR-006: erros são logados; se a mensagem embutisse o valor do campo, um
// payload com segredo (access_token/raw_signature) vazaria para o log. O
// contrato (json_utils.h::wrong_type/missing) só inclui chave e nome-do-tipo.

TEST(FailSecure, ErroDeTipoNaoVazaOValorDoCampo) {
    // arrange — um "campo errado" cujo valor simula um segredo
    const std::string valor_secreto = "raw_signature_super_secreta_base64_AAAA";
    const json j = {{"raw_signature", 12345}};  // tipo errado de propósito (number)
    // (o valor secreto acima NÃO está no JSON; o ponto é garantir que, mesmo se
    //  estivesse, a mensagem só falaria de chave+tipo — verificamos via o número)

    // act — pedir como string falha; a mensagem deve citar a CHAVE e o TIPO,
    // jamais o conteúdo do valor.
    const auto v = J::get_string(j, "raw_signature");

    // assert
    ASSERT_FALSE(v.has_value());
    EXPECT_NE(v.error().find("raw_signature"), std::string::npos);  // chave: ok logar
    EXPECT_EQ(v.error().find("12345"), std::string::npos);          // valor: NUNCA
    EXPECT_EQ(v.error().find(valor_secreto), std::string::npos);
}

TEST(FailSecure, ErroDeAusenciaSoCitaAChaveNaoOutrosValoresDoPayload) {
    // arrange — payload com um segredo em OUTRO campo
    const json j = {{"access_token", "tok_secreto_abcdef_ghijkl"}};

    // act — pedir um campo ausente; a mensagem não pode arrastar o token presente
    const auto v = J::get_string(j, "campo_inexistente");

    // assert
    ASSERT_FALSE(v.has_value());
    EXPECT_NE(v.error().find("campo_inexistente"), std::string::npos);
    EXPECT_EQ(v.error().find("tok_secreto_abcdef_ghijkl"), std::string::npos);
}

}  // namespace
