# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Shared vocabulary types — camada neutra acessível por todos os layers
# (Front/Mid/Back/Foundation) sem criar ciclo de dependência.
#
# Hoje contém apenas SecureString (S1). Sem dependências externas: usa apenas
# POSIX (sys/mman.h, sys/prctl.h) disponível em qualquer Linux-glibc.

add_library(bird_id_signer_shared STATIC
    secure_string.cpp
)

target_include_directories(bird_id_signer_shared PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)
