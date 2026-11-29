# Plan de evidencia y trazabilidad TRL 5 → 9 (`dtn-core`)

Este documento congela **qué se puede afirmar hoy** y **qué falta para cerrar
cada nivel**. La corrección del alcance es explícita: el hardware disponible es
**solo ESP32**. Por tanto, el trabajo realizado lleva el *subsistema de software*
a TRL 5, pero **no cierra TRL 5 formalmente** porque faltan (a) topología física
de 3+ nodos con radios y (b) interoperabilidad binaria con otra implementación
DTN. TRL 6–9 permanecen como planes con gates abiertos.

## 1. Estado de la afirmación

| Nivel | Afirmación permitida hoy | Evidencia | Estado |
|-------|--------------------------|-----------|--------|
| TRL 4 | Componentes validados en laboratorio: parser BPv7, BIB-HMAC-SHA2, WAL CRC32C con read-back, ARQ COBS, silicio ESP32-WROOM-32 | `README.md`, repo `dtn-esp32-node` (`139,312 B`, `752 us`) | Cerrado |
| TRL 5 (software) | Subsistema integrado en host: ADU multi-fragmento, CGR multi-salto, BIB+BCB, store-and-forward 3 nodos, replay de WAL | `cargo test --test multinode_topology` (cadena), `emu/testbed_topology.sh` (smoke test de ingesta en 3 procesos) | **Cerrado** |
| TRL 5 (formal) | Subsistema integrado en entorno relevante con interoperabilidad demostrada | Requiere 3+ ESP32 físicos/SX1262 y `dtn7-rs`/`ION` | **Abierto** |
| TRL 6–9 | Prototipo espacial, calificación y heritage | Requiere hardware de misión | **Abierto** |

No se debe escribir "TRL 5 completado" sin calificarlo como *software* mientras
los dos gates anteriores estén abiertos.

## 2. Evidencia ejecutada en esta revisión

Comandos ejecutados desde la raíz de `dtn-core` con Rust 1.80. Resultado:
**0 errores y 0 warnings**.

```fish
cargo test --all-targets          # lib + bins + integración + benches + ejemplos
cargo test                        # 121 unitarios, 1 test de CLI, 2 caos, 4 topología, 1 estrés, 15 doctests
cargo doc --no-deps               # documentación
cargo build --release --target riscv32imc-unknown-none-elf --features rv32-sim --example rv32_sim
cargo run --example esp32_node    # perfil de SRAM en host
bash emu/testbed_topology.sh      # smoke test: 3 demonios UDP ingieren y sellan WAL
```

| Prueba | Qué demuestra | Resultado |
|--------|---------------|-----------|
| `bpsec::bcb::tests::rfc9173_appendix_a2_known_answer_vector` | AES-GCM contra el vector oficial RFC 9173 A.2 (ciphertext + tag) | PASS |
| `bpsec::bcb::tests::attach_decrypt_roundtrip_and_tamper_detection` | Inserción de BCB, cifrado/descifrado y rechazo de ciphertext/clave manipulados | PASS |
| `bpsec::bcb::tests::tampered_aad_scope_fails_authentication` | El scope del AAD está autenticado | PASS |
| `processor::fragmentation::tests::overlapping_fragments_merge_without_double_counting` | Solapamientos se fusionan sin duplicar bytes | PASS |
| `processor::fragmentation::tests::end_to_end_reassembly_of_bpv7_fragment_bundles` | ADU reconstruido desde bundles BPv7 reales, orden arbitrario | PASS |
| `processor::pipeline::tests::fragment_uses_payload_bytes_not_whole_bundle` | El fragmento completo se entrega localmente; **no** se encola como bundle | PASS |
| `routing::cgr::tests::multi_hop_route_waits_for_future_contact` | CGR espera contacto futuro en el segundo salto | PASS |
| `routing::cgr::tests::alternate_path_with_faster_first_hop_wins` | Selección de ruta alternativa | PASS |
| `routing::cgr::tests::oversized_bundle_cannot_use_a_short_contact` | Volume-aware contact windows | PASS |
| `tests/multinode_topology.rs::three_node_store_and_forward_chain` | Nodo 1 → 2 → 3 con WAL en el destino sin ruta | PASS |
| `tests/multinode_topology.rs::bcb_then_bib_is_verified_at_acceptor` | Cadena BCB→BIB y rechazo de manipulación | PASS |
| `tests/chaos_matrix.rs` | Matriz de bundles válidos/expirados/malformados/ruido | PASS |
| `tests/stress_pipeline.rs` | Parser → anillo SPSC → WAL → sumidero de disco simulado (5000 iteraciones) | PASS |
| `src/bin/dtn-cli.rs` tests | El CLI genera bundles RFC 9171 que el propio state machine acepta | PASS |

La API pública y los errores `Copy` se mantuvieron: `no_std`, sin heap, buffers
`const`/prestados, Rust 1.80. `aes-gcm 0.10.3` se fijó con
`default-features = false, features = ["aes"]` porque 0.11.x exige Rust ≥1.85.

## 3. Matriz de trazabilidad requisito → evidencia

| Requisito TRL 5 | Implementación | Evidencia | Estado |
|-----------------|----------------|-----------|--------|
| Confidencialidad BPSec | `src/bpsec/bcb.rs` (BCB tipo 12, contexto 2, RFC 9173 §4) | KAT A.2 + tests de manipulación | Cerrado en software |
| Integridad BPSec | `src/bpsec.rs` (BIB tipo 11, contexto 1, RFC 9173 §3) | Tests RFC 9173 + pipeline gate | Cerrado |
| Reensamblado multi-fragmento end-to-end | `AduReassembler`, `AduReassemblySlot`, `ingest_payload()` para payload ya desencriptado | Tests de solapamiento/ADU, `reassembles_already_decrypted_payload` y test de integración | Cerrado en software |
| No reenviar fragmentos incompletos | `IngestionPipeline` devuelve `PendingReassembly` / `StoreLocal` | Test de pipeline con 3 fragmentos | Cerrado |
| CGR multi-salto | `src/routing/cgr.rs` | 5 tests (EAT, alternativas, volumen, capacidad) | Cerrado en software |
| Firmware alineado con el motor | `../dtn-esp32-node`: `AduReassembler`, `ContactGraph`, `verify_bib_then_decrypt`, `StoreLocal` sin WAL | `cargo +esp check/build --bin dtn-esp32-node` y con `--features stress-test`: 0 errores/0 warnings | Cerrado en compilación; abierto en silicio (pendiente de flashear y medir) |
| Store-and-forward multi-nodo | `tests/multinode_topology.rs` (cadena 1→2→3 en proceso); `emu/testbed_topology.sh` solo verifica ingesta/WAL en 3 procesos | 3 nodos host + WAL en destino | Cerrado en host |
| Replay de WAL en arranque | `src/storage/wal.rs::scan_forwarding_wal_ring`, invocado en el arranque de `src/bin/dtnd.rs` | Tests `ring_scan_locates_active_slot_and_replays_across_wrap` y `ring_replay_recovers_exact_76_and_88_byte_bundles_with_hop_42` | Cerrado en host (scanner); el reinicio real del daemon no está automatizado |
| Topología física 3+ ESP32 / LoRa SX1262 | — | Requiere 3 placas + 2 radios | **Abierto** |
| Interoperabilidad binaria `dtn7-rs` / `ION-DTN` | — | Requiere binarios externos y corpus de bundles | **Abierto** |
| Gestión de claves/IV y key-wrap | Fuera de alcance (política local; RFC 9173 §4.5) | Requiere KMS o AES-KW para interop plena | **Abierto** |

## 4. Gates para cerrar TRL 5 (solo con ESP32 disponible)

1. **Topología física mínima (3 ESP32).** Aunque solo se dispone de ESP32, se
   puede cerrar con 3 placas por UART2 usando `ReliableSerialCla` (COBS +
   Stop-and-Wait), sin SX1262. Para UDP entre hosts, `emu/testbed_topology.sh`
   ya cubre la forma software; la forma física debe repetir el mismo
   `tests/multinode_topology.rs` con cada nodo en una placa.
   - Criterio de aceptación: 3 ESP32, 100 bundles de 256 B, 0 pérdidas no
     recuperadas tras `max_retries`, captura de logs UART y contadores
     `SystemMetrics::snapshot()`.
   - Si hay una sola placa, este gate no se puede cerrar: documentarlo como
     limitación, no simularlo.
2. **Interoperabilidad binaria.** Instalar `dtn7-rs` o `ION-DTN` en un host y
   intercambiar bundles **sin reinterpretación**: mismo CBOR, mismo BIB/BCB,
   mismos EIDs `ipn`.
   - Criterio: el par `cargo run --bin dtn-cli send ...` ↔ `dtnd`/`dtn7` acepta
     bundles en ambas direcciones, con BIB y BCB verificados. Adjuntar
     `tcpdump`/captura de payloads con hash SHA-256.
   - Bloqueo actual: no hay binarios instalados en el entorno.
   - El perfil BCB implementado no soporta key-wrap ni multi-target: para interop
     con una pila que los exija hay que ampliar el perfil o negociar un perfil
     común (documentar el perfil en el capture).
3. **Evidencia actualizada.** Regenerar `evidence/dtn-core/*.png` con las
   cifras reales (121/7/15); la captura actual muestra 26 tests y está obsoleta.

## 5. Plan TRL 6 → 9

### TRL 6 — Prototipo en entorno relevante
- **Software:** watchdog y FDIR por tarea, boot A/B con marca de "bueno",
  particiones de configuración con CRC, inyección de fallos en memoria (no solo
  corrupción de bundle antes del parser), soporte FRAM/ECC para el WAL.
- **Hardware:** ESP32 con sensores térmicos, cámara TVAC, fuente de alimentación
  controlada y registro de vacío/temperatura.
- **Salida:** informe TVAC con min/max y latencia bajo -40/+85 °C, matriz de
  fallos inyectados y decisión FDIR.
- **Estado:** no demostrable con el ESP32 sin cámara TVAC ni memorias ECC/FRAM.

### TRL 7 — Entorno espacial
- **Software:** parser TLE + SGP4/propagador, generador de contact plan con
  reload atómico y versionado, integración con GPS/ADCS y bus de plataforma.
- **Hardware:** CubeSat/PocketQube o globo estratosférico >30 km con ADCS/GPS y
  segmento terreno.
- **Salida:** contact plan generado desde TLE, dos pases de seguimiento ejecutados,
  log de reconfiguración sin pérdida de bundles.
- **Estado:** no demostrable sin plataforma de vuelo.

### TRL 8 — Calificación de vuelo
- **Software:** matriz de trazabilidad (esta sección es la semilla), plan V&V,
  cobertura y análisis estático, SBOM/provenance reproducible, configuración
  bajo control, scripts E2E FlatSat/Flight-Model.
- **Hardware:** radio definitiva, ensayos EMC/EMI, inspección NASA-STD-8739.8.
- **Salida:** paquete de calificación firmado con desviaciones cerradas.
- **Nota:** "NASA-style fault injection" en el README **no** implica
  certificación NASA.

### TRL 9 — Operación nominal / heritage
- **Software:** telemetría validada (usar `SystemMetrics::snapshot()` en el
  daemon, array de downlink y decodificador en tierra), detección de anomalías,
  sincronización de tiempo y soak tests de larga duración.
- **Hardware:** operación real en órbita/espacio profundo con contacto con
  estación terrena.
- **Salida:** log de misión continuo y carta de flight heritage.
- **Estado:** imposible sin misión; el repo solo provee los contadores.

## 6. Reglas de evidencia para futuras actualizaciones

1. Toda cifra del README debe tener un comando reproducible y una captura con
   fecha/commits; si el comando cambia, regenerar la captura en la misma PR.
2. Ningún test en `test/` (singular) cuenta: Cargo solo compila `tests/`. Los
   archivos huérfanos quedan fuera del conteo y deben migrarse o eliminarse.
3. Los benchmarks deben medir la ruta que dicen medir: `pipeline_bench` y
   `throughput_bench` necesitan bundles válidos y un contador de ADUs
   entregados antes de citar throughput BPv7.
4. Para cualquier afirmación de TRL ≥6 se requiere evidencia de silicio/plataforma; los
   tests de host no sustituyen TVAC, radiación ni operación orbital.
5. El perfil BPSec (BIB scopes, BCB scopes, claves, IV) debe declararse en cada
   captura de interoperabilidad para evitar comparar perfiles incompatibles.
