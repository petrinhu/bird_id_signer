# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Foundation (ADR-001) — mecanismo puro: ILogger+Redactor (F5), CurlHttpClient (F2).
# SecureString (S1) foi movido para src/shared/ (camada neutra — resolve ADR-001).
# json_utils.h (F3) é header-only (sem .cpp). Sem tipos de domínio aqui.

add_library(bird_id_signer_platform STATIC
    logger.cpp
    redactor.cpp
    http_client.cpp
    keyring_store.cpp
    cess_gateway.cpp
    bird_id_gateway.cpp
    pem_certificate_parser.cpp
)

target_include_directories(bird_id_signer_platform PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/src          # para include de src/core/ (i_http_client.h) e src/shared/
    ${LIBCURL_INCLUDE_DIRS}
    ${LIBSECRET_INCLUDE_DIRS}
)

target_link_libraries(bird_id_signer_platform PUBLIC
    bird_id_signer_shared
    nlohmann_json::nlohmann_json
    ${LIBCURL_LIBRARIES}
    ${LIBSECRET_LIBRARIES}
    OpenSSL::Crypto              # G5: parse de PEM (pem_certificate_parser)
)

target_link_directories(bird_id_signer_platform PUBLIC
    ${LIBCURL_LIBRARY_DIRS}
    ${LIBSECRET_LIBRARY_DIRS}
)

target_compile_options(bird_id_signer_platform PRIVATE
    ${LIBCURL_CFLAGS_OTHER}
)
