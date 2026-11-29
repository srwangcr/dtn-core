# dtn-core — Motor DTN (BPv7) `no_std` y cero asignaciones

[![cargo test](https://img.shields.io/badge/cargo%20test-passing-brightgreen.svg)](#verificacion)
[![cargo miri](https://img.shields.io/badge/cargo%20miri-nightly-blue.svg)](#verificacion)
[![no_std](https://img.shields.io/badge/Rust-no__std-orange.svg)](https://docs.rust-embedded.org/book/intro/no-std.html)
[![Licencia](https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-blue.svg)](#licencia)

Requiere Rust estable 1.80 o posterior (fijado en `rust-toolchain.toml`).
Miri se ejecuta con `nightly` porque no es componente del toolchain estable.

## Índice / Index

- [Español](#español)
- [English](#english)

---

## Español

`dtn-core` implementa los componentes centrales de un motor DTN (Bundle
Protocol v7, RFC 9171) para sistemas embebidos *bare-metal* y `no_std`.
Garantías de diseño:

- **Cero asignaciones en el hot-path.** El crate es estrictamente `#![no_std]`;
  no enlaza `alloc`. Cada buffer es un slice prestado o un arreglo de tamaño
  constante definido por el llamador.
- **Zero-copy con lifetimes explícitos.** Los parsers devuelven referencias al
  slice original; no se copian cabeceras ni payloads BP.
- **Errores explícitos.** Toda operación falible devuelve
  `DtnResult<T> = Result<T, DtnError>`, un discriminante `Copy` sin `panic`
  ante entrada hostil.
- **Corrección con memoria débil.** El ring buffer SPSC usa acquire/release;
  las métricas usan relaxed / fetch-min / fetch-max según corresponda.
- **Persistencia atómica.** Cada registro del WAL se sella en una página con
  CRC32C y número de secuencia monótono; `recover()` descarta escrituras
  parciales y corrupción de bits. `scan_wal_ring()` reconstruye un anillo de
  16 sectores reutilizando una sola página de 4 KiB. `scan_forwarding_wal_ring()`
  solo visita registros con el magic `b"WE\x01"` y estado válido: los bytes CBOR
  crudos o heredados se descartan sin convertirse en un `next_hop` basura. Los
  registros de reenvío llevan un `WalEnvelope` de 28 B con estados `Pending` /
  `Delivered` / `PendingRoute`, un `bundle_uid` de 128 bits derivado de la
  identidad canónica BPv7 y el `next_hop`. Los `Delivered` son **tombstones compactos** (solo el
  envelope, sin bytes del bundle) y el replay los empareja por UID de 16 B.
  Los `PendingRoute` se re-evalúan contra el plan de contactos en el arranque.
  El CRC32C protege únicamente la página del WAL; **no es un ID de bundle ni un
  contexto BPSec**.
- **Integridad BPSec.** El pipeline verifica el BIB antes de encolar: bloque
  canónico tipo 11 con ASB de RFC 9172 y único contexto RFC 9173
  `BIB-HMAC-SHA2 = 1`, SHA variant `5` (HMAC 256/256). La IPPT se construye
  según RFC 9173 §3.7 con **`Scope Flags = 1`** (`BIB_SCOPE_PRIMARY_BLOCK =
  0x01`, Primary + Payload); la cabecera del bloque objetivo no se incluye en el
  scope actual. No hay contexto CRC32C inventado; cualquier alteración del
  payload o del tag produce `DropIntegrityFailed` sin `alloc`.
- **Reenvío del bundle completo y transaccional.**
  `OutboundBundleQueue<SLOTS, MAX_BUNDLE_SIZE>` guarda
  `[next_hop: u64 LE | len: u16 LE | bytes BPv7 completos]`. Una entrada recién
  encolada queda `pending` y no es visible hasta `mark_last_persisted()`, que el
  firmware llama solo tras verificar Flash; un fallo usa
  `discard_last_pending()`. `ForwardNextHop` significa que la entrada **sí**
  existe; con la cola llena se devuelve `StoredPendingForward` (persistido, no
  encolado) o `DropBackpressure`. Sin contacto, `DropNoRoute` se convierte en
  `PersistedToWal` y se ACK para conservar el bundle. Los bundles recuperados
  del WAL se reinyectan con su `next_hop` original; los `PendingRoute` vuelven a
  consultar el plan de contactos y los fragmentos pendientes de reensamblado
  nunca se escriben como bundles encaminables.
- **Enlace confiable.** `ReliableSerialCla` añade Stop-and-Wait ARQ sobre COBS
  con tiempo inyectado (`u64`). `send()` devuelve `QueueFull` si ya hay una
  trama en vuelo (`AwaitingAck`) o el enlace falló (`Failed`). La recepción
  **no confirma automáticamente**: crea `PendingCommit` y el firmware solo
  envía el ACK con `commit_rx_ack()` tras verificar Flash; ante fallo BPSec o
  Flash usa `reject_rx_nack()`. Tras agotar `max_retries` el bundle se retiene
  en el WAL y el backoff llama a `reset_transport()`, que conserva `seq` y
  `expected_seq`; `reset_session()` queda reservado al arranque en frío.

### Módulos

| Módulo | Contenido |
|--------|-----------|
| `error` | `DtnError` / `DtnResult`: errores `Copy`, sin `std::error::Error`. |
| `parser::cbor` | Primitivas CBOR acotadas: longitudes, saltos con límite de profundidad. |
| `parser::primary_block` | Bloque primario RFC 9171 (arreglo de 8–11 elementos) y formato mapa heredado; `ParsedBundleHeader::rfc_array` distingue ambos. |
| `parser::extension_blocks` | Bloques canónicos (Payload=1, Previous Node=6, Bundle Age=7, Hop Count=10) y validación de edad/saltos. |
| `processor::state_machine` | Política RFC 9171: expiración, longitud de lifetime, Bundle Age, Hop Count, flags de borrado, payload único y último. |
| `processor::fragmentation` | `ReassemblySlot` (rangos y duplicados) y `AduReassembler`: reensamblado end-to-end del ADU a partir de fragmentos BPv7 reales, con identidad por bundle, orden arbitrario y solapamientos fusionados. `ingest_bundle()` valida y reensambla; `ingest_payload()` admite payload ya desencriptado por BCB. |
| `processor::pipeline` | `IngestionPipeline`: validación → reensamblado → selector de intervalos o grafo CGR multi-salto → cola estática de bundles completos → WAL. Un fragmento completo se entrega al aplicación (`StoreLocal`), nunca se reenvía como bundle. Decisiones: `ForwardNextHop`, `StoreLocal`, `StoredPendingForward`, `PersistedToWal`, `DropBackpressure`. |
| `routing::interval_tree` | Selector de un salto `CgrIntervalTree<const CAP>` con búsqueda EAT; solapamientos prefieren la ventana activa más larga. |
| `routing::cgr` | `ContactGraph<const CONTACTS, const NODES>`: CGR estático multi-salto sin asignaciones, Dijkstra dependiente del tiempo, espera de contactos futuros, rutas alternativas y selección de primer salto por EAT. |
| `storage::ring_buffer` | `LockFreeRingBuffer<const SIZE>` SPSC alineado a 64 bytes. |
| `storage::outbound` | `OutboundBundleQueue<SLOTS, MAX_BUNDLE_SIZE>`: cola estática con frame `[next_hop u64 LE | len u16 LE | bundle BPv7 completo]`; entradas `pending` invisibles hasta `mark_last_persisted()`. |
| `storage::crc32c` | CRC32C (Castagnoli) sin tabla, por chunks (integridad del WAL, no BPSec). |
| `storage::wal` | `DirectWal<const PAGES>`: 1 registro por página de 4096 B, `WalEnvelope` de 28 B con magic `b"WE\x01"`, `bundle_uid` de 128 bits y estados `Pending` / `Delivered` / `PendingRoute`; `append_record()`, `append_bundle()`, tombstones compactos, `scan_wal_ring()` y `scan_forwarding_wal_ring()` (anillo de 16 sectores con un solo buffer de 4 KiB, descarta registros sin envelope). |
| `storage::disk_sink` | `DiskBlockStore<const MAX_PAGES>` y `recover()` sobre el WAL en disco. |
| `bpsec` | BIB tipo 11 con ASB RFC 9172 y RFC 9173 `BIB-HMAC-SHA2=1` (SHA variant 5, HMAC 256/256); IPPT §3.7, `attach()` / `verify()` sin `alloc` y feature `bpsec`. |
| `bpsec::bcb` | BCB tipo 12 con `BCB-AES-GCM` (RFC 9173 §4): A128GCM/A256GCM, tag de 128 bits, scopes 0x00/0x01, vector oficial Appendix A.2, `attach()` / `decrypt()` sin `alloc` y feature `bcb`. `verify_bib_then_decrypt()` encadena BIB→BCB en el acceptor. |
| `cla::udp` | `UdpFrameBuffer<const MAX_FRAME_SIZE>` sin heap. |
| `cla::serial` | `SerialFraming<const RX, const TX>` con COBS (`0x00` delimitador) para UART/RS-485. |
| `cla::reliable` | `ReliableSerialCla` sobre COBS: cabecera `[tipo|seq u16]`, Stop-and-Wait ARQ con timeout inyectado, `QueueFull` si hay trama en vuelo, ACK/NACK diferido (`commit_rx_ack()` / `reject_rx_nack()`), `max_retries` y `reset_transport()` que preserva la ventana de secuencias. |
| `telemetry::metrics` | Contadores y latencia atómicos (`snapshot()`, `reset()`). |

### Arquitectura

```mermaid
flowchart LR
    UDP[UDP / UART CLA] --> F[COBS / frame buffer]
    ARQ[ReliableSerialCla<br/>Stop-and-Wait ACK/NACK] --> F
    F --> CBOR[Parser CBOR zero-copy]
    CBOR --> BCB{BPSec BCB-AES-GCM<br/>RFC 9173 §4 / vector A.2}
    BCB -->|tag invalido| DROP[Descartado antes de encolar]
    BCB -->|valido| BIB{BPSec BIB-HMAC-SHA2<br/>RFC 9172 ASB / RFC 9173 §3.7<br/>Scope Flags = 1}
    BIB -->|invalido| DROP
    BIB -->|valido| SM[State machine RFC 9171]
    SM --> R[Reensamblado ADU / Interval Selector<br/>o ContactGraph CGR multi-salto]
    R -->|con contacto| Q[OutboundBundleQueue<br/>bundle BPv7 completo + next_hop]
    R -->|sin contacto / cola llena| WAL
    Q --> WAL[WAL: WalEnvelope 28 B<br/>bundle_uid 128 bit + CRC32C]
    WAL --> RING[Anillo 16 sectores<br/>scan_wal_ring]
    RING -->|Pending con ruta: reinyeccion en boot| Q
    RING -->|PendingRoute: re-evaluar contactos| R
    RING -->|Delivered: tombstone compacto por UID| SKIP[Omitido en replay]
```

### Uso mínimo

```rust
use dtn_core::processor::state_machine::{BundleProcessor, ProcessStatus};

let bundle = [
    0x9f, 0x88, 0x07, 0x00, 0x00,
    0x82, 0x01, 0x00, 0x82, 0x01, 0x00, 0x82, 0x01, 0x00,
    0x82, 0x00, 0x01, 0x19, 0xea, 0x60,
    0x85, 0x01, 0x01, 0x00, 0x00, 0x41, 0x58, 0xff,
];
let result = BundleProcessor::process_bundle(&bundle, 1_000, None);
assert_eq!(result.status, ProcessStatus::Accepted);
```

### Verificación

```fish
cargo test --lib                  # 121 tests unitarios
cargo test --bins                 # binarios (1 test en dtn-cli)
cargo test                        # integración (7) + doctests (15)
cargo +nightly miri test --lib    # provenance / data races (121 tests)
cargo bench --no-run              # compila todos los benchmarks
cargo doc --no-deps               # Documentación sin warnings
```

> Verificado en esta revisión: `cargo test` pasa con 121 tests unitarios,
> 7 tests de integración (2 caos + 1 estrés + 4 topología multi-nodo) y 15
> doctests, con **0 errores y 0 warnings**. La trazabilidad completa y los gates
> de hardware pendientes están en [`docs/TRL_EVIDENCE_PLAN.md`](docs/TRL_EVIDENCE_PLAN.md).

Para benchmarks de rendimiento:

```fish
cargo bench --bench pipeline_bench
```

### ESP32 y despliegue `no_std`

El ejemplo [`examples/esp32_node.rs`](examples/esp32_node.rs) muestra una
configuración de bajo SRAM (COBS 256+256 B, cola de salida 4 x 256 B,
ADU 128 B, WAL 1 página) y se ejecuta en host con:

```fish
cargo run --example esp32_node
```

Para firmware real en ESP32:

1. Añadir `dtn-core` como dependencia de un crate `esp-hal` / `esp-idf-sys`.
2. Seleccionar el target: `xtensa-esp32-espidf` (ESP32 clásico) o
   `riscv32imc-esp-espidf` (ESP32-C3/C6). Instalarlo con
   `rustup target add <target>` y usar `espup` para el toolchain Xtensa.
3. Llamar a `IngestionPipeline::ingest_and_route` desde una tarea de alta
   prioridad; alimentar `SerialFraming::push_byte` desde la ISR del UART y
   enviar `OutboundBundleQueue::front_parts()` completo por el CLA.
4. Ajustar las const-generic al SRAM disponible. El ejemplo usa menos de 5 KB
   en buffers del llamador (cola de 4 slots x 256 B); el WAL de 1 página
   (4096 B) domina el presupuesto. Estos arreglos son temporales en stack o
   propiedad del llamador, **no `.bss`/`.data` estáticos**; el crate no declara
   buffers grandes como `static`.
5. En placas sin 4096 B contiguos, reducir el WAL a 0 páginas usando el
   fallback directo a `DiskBlockStore` o aumentar el heap del RTOS.

También se incluye el firmware RV32 de ejemplo:

```fish
cargo build --release --target riscv32imc-unknown-none-elf --features rv32-sim --example rv32_sim
```

### Inyección de caos

```fish
cargo run --bin dtnd
cargo run --bin chaos_injector -- --target 127.0.0.1:4556 --interval-ms 50 --count 500
cargo test --test chaos_matrix -- --nocapture
```

La matriz cubre bundles válidos, expirados, sin payload, truncados, bitflips,
ruido y estrés en lotes cortos. La terminología "NASA-style" describe la
práctica de fault injection; no implica certificación ni equivalencia con
pruebas de radiación.

### Limitaciones y roadmap

- BPSec: BIB (RFC 9172/9173 §3) y BCB-AES-GCM (RFC 9173 §4, vectores A.2)
  implementados. El BCB cubre un objetivo (payload), A128GCM/A256GCM, tag de
  128 bits y scopes 0x00/0x01; **no** soporta `AES Key Wrap` (parámetro 3),
  multi-target ni intercambio de claves. Las claves/IV se aprovisionan por
  política local, permitido por RFC 9173 §4.5. El CRC32C del WAL **no** es un
  contexto BPSec.
- Reensamblado end-to-end implementado (`AduReassembler`): fusiona
  solapamientos y acepta orden arbitrario; un ADU completo se entrega a la
  aplicación (`StoreLocal`) y nunca se reenvía como un fragmento suelto.
- CGR multi-salto implementado sobre un plan de contactos estático con EAT y
  rutas alternativas. El plan dinámico derivado de TLE y la recarga atómica en
  vuelo siguen siendo trabajo futuro (TRL 7).
- El ACK de recepción es explícito: el firmware debe llamar a
  `commit_rx_ack()` solo después de aceptar el bundle y verificar la página
  Flash. Llamarlo antes anuncia durabilidad no comprobada.
- TCP, BLE y LoRa quedan para una iteración futura (UDP y UART/COBS disponibles).
- `LockFreeRingBuffer` es SPSC; la cola de reenvío es
  `OutboundBundleQueue`, estática y de un solo productor/consumidor en el
  super-loop del firmware.
- `DirectWal::append` rechaza registros mayores que una página en lugar de
  dividirlos: evita anunciar como durables registros parcialmente escritos.

### Lo que no se puede demostrar con el hardware actual (1× ESP32)

Aunque `dtn-core` esté en TRL 5 de software y el firmware
[`../dtn-esp32-node`](../dtn-esp32-node) ya use `AduReassembler`, `ContactGraph`
y BIB→BCB, con una sola placa no se pueden cerrar:

- **Topología física 3+ nodos:** `emu/testbed_topology.sh` es un smoke test UDP
  de 3 procesos en host, no una cadena forwarding entre ESP32.
- **Multi-salto real y LoRa:** no hay radios SX1262 ni segundos/terceros nodos.
- **Interoperabilidad binaria** con `dtn7-rs` / `ION-DTN`: sin binarios ni
  capturas de otra pila DTN.
- **Métricas de la revisión migrada:** el firmware compila, pero todavía hay
  que flashear y medir SRAM, consumo, latencia BCB/ADU/CGR y tamaño de imagen.
- **Gestión de claves real:** BCB usa claves/IV de demostración; no hay KMS ni
  rotación.
- **Calidad espacial:** watchdog/FDIR, boot A/B, FRAM/ECC, inyección SEU y TVAC.
- **Vuelo:** globo/CubeSat, planes desde TLE, calificación ECSS/NASA, EMC/EMI y
  *flight heritage*.

### Hoja de ruta de madurez tecnológica (TRL 4 -> TRL 9)

Estado actual: **TRL 5 en software** (integración verificada en host con topología UDP de 3 nodos, reensamblado ADU, CGR multi-salto, BCB+BIB y replay de WAL). El firmware `dtn-esp32-node` ya ha migrado a esas APIs. El **cierre formal de TRL 5 sigue pendiente** porque no hay topología física 3+ ESP32/LoRa ni interoperabilidad binaria con `dtn7-rs`/`ION-DTN`; ver [`docs/TRL_EVIDENCE_PLAN.md`](docs/TRL_EVIDENCE_PLAN.md).

- [x] **TRL 4 — Validación de componentes en laboratorio:** Parser BPv7 (RFC 9171), BPSec BIB-HMAC-SHA2 (RFC 9172/9173), anillo WAL de 16 sectores con *read-back*, Stop-and-Wait ARQ sobre COBS y pruebas en hardware (`139,312 B`, `752 us`).
- [x] **TRL 5 (software) — Subsistema integrado:** Reensamblado multi-fragmento end-to-end, CGR multi-salto, BCB-AES-GCM con KAT RFC 9173 A.2, BIB→BCB en el acceptor, store-and-forward de 3 nodos en host y replay de WAL. Prueba: `cargo test --test multinode_topology` (cadena 1→2→3) y `bash emu/testbed_topology.sh` (smoke test de ingesta en 3 procesos).
- [ ] **TRL 5 (cierre formal) — Entorno relevante:** Topología multi-nodo **física** (3+ ESP32 por UART2 / LoRa SX1262) e interoperabilidad binaria con `dtn7-rs`/`ION-DTN`. Gate abierto: solo se dispone de ESP32, sin radios SX1262 ni binarios de interop.
- [ ] **TRL 6 — Prototipo demostrado en entorno relevante:** Portabilidad a MCU con ECC/FRAM o RISC-V tolerante a radiación (NOEL-V/LEON3), Watchdog/FDIR con particiones A/B, pruebas térmicas/vacío (TVAC) e inyección de fallos SEU en memoria.
- [ ] **TRL 7 — Demostración de prototipo en entorno espacial:** Integración en plataforma CubeSat/PocketQube o globo estratosférico (`> 30 km`) con carga dinámica de planes de contacto desde TLE orbitales.
- [ ] **TRL 8 — Sistema calificado para vuelo:** Cierre de calificación (ECSS-E-ST-40C / NASA-STD-8739.8), ensayos EMC/EMI con radio espacial definitiva y pruebas *End-to-End* en FlatSat/Flight Model.
- [ ] **TRL 9 — Operación nominal en misión:** Operación continua en órbita o espacio profundo con telemetría validada y acreditación de *Flight Heritage*.

### Licencia

MIT o Apache-2.0, a elección del usuario. Ver [LICENSE-MIT](LICENSE-MIT) y
[LICENSE-APACHE](LICENSE-APACHE).

---

## English

`dtn-core` implements core components of a DTN engine (Bundle Protocol v7,
RFC 9171) for bare-metal and `no_std` embedded systems. Design guarantees:

- **Zero heap allocation in the hot path.** The crate is strictly `#![no_std]`
  and never links `alloc`. Every buffer is a borrowed slice or a caller-owned
  const-sized array.
- **Zero copy with explicit lifetimes.** Parsers return references into the
  original packet; BP headers and payloads are never duplicated.
- **Explicit errors.** Every fallible operation returns `DtnResult<T>` with a
  `Copy` `DtnError` discriminant, never a panic on hostile input.
- **Weak-memory correctness.** The SPSC ring buffer uses acquire/release;
  metrics use relaxed / fetch-min / fetch-max as appropriate.
- **Atomic persistence.** Each WAL record is sealed in a page with CRC32C and a
  monotonic sequence number; `recover()` discards torn writes and bit flips.
  `scan_wal_ring()` recovers a 16-sector ring using a single 4 KiB page.
  `scan_forwarding_wal_ring()` only visits records with the `b"WE\x01"` magic
  and a valid state, so raw CBOR or legacy bytes are discarded instead of being
  read as a bogus `next_hop`. Forwarding records carry a 28-byte `WalEnvelope` with `Pending` /
  `Delivered` / `PendingRoute` states, a 128-bit `bundle_uid` derived from the
  canonical BPv7 identity, and `next_hop`. `Delivered` records are **compact
  tombstones** (envelope only, no bundle bytes) matched by 16-byte UID during
  replay; `PendingRoute` records are re-evaluated against the contact plan at
  boot. CRC32C protects only the WAL page; it is **neither a bundle ID nor a
  BPSec context**.
- **BPSec integrity.** The pipeline verifies the BIB before enqueueing:
  canonical block type 11 with an RFC 9172 ASB and the single RFC 9173 context
  `BIB-HMAC-SHA2 = 1`, SHA variant `5` (HMAC 256/256). The IPPT is built per
  RFC 9173 §3.7 with **`Scope Flags = 1`** (`BIB_SCOPE_PRIMARY_BLOCK = 0x01`,
  Primary + Payload); the target block header is not in the current scope.
  There is no invented CRC32C context; tampering with the payload or tag yields
  `DropIntegrityFailed` without allocation.
- **Transactional complete-bundle forwarding.**
  `OutboundBundleQueue<SLOTS, MAX_BUNDLE_SIZE>` stores
  `[next_hop: u64 LE | len: u16 LE | complete BPv7 bytes]`. A new entry is
  `pending` and invisible until `mark_last_persisted()` after Flash
  verification; failure uses `discard_last_pending()`. `ForwardNextHop` means
  the entry really exists; a full queue yields `StoredPendingForward`
  (persisted, not queued) or `DropBackpressure`. With no contact, `DropNoRoute`
  becomes `PersistedToWal` and is ACKed so the bundle is kept. WAL-recovered
  bundles are re-injected with their original `next_hop`, `PendingRoute`
  records re-query the contact plan and fragments awaiting reassembly are
  never written as routable bundles.
- **Reliable link.** `ReliableSerialCla` adds Stop-and-Wait ARQ over COBS with
  injected `u64` ticks. `send()` returns `QueueFull` when a frame is already in
  flight (`AwaitingAck`) or the link failed (`Failed`). RX creates a
  `PendingCommit` but **does not auto-ACK**: the firmware sends the ACK with
  `commit_rx_ack()` only after Flash verification, or `reject_rx_nack()` on
  BPSec/Flash failure. After `max_retries` the bundle is retained in the WAL
  and the backoff calls `reset_transport()`, preserving `seq` and
  `expected_seq`; `reset_session()` is reserved for a cold start.

### Modules

| Module | Contents |
|--------|----------|
| `error` | `DtnError` / `DtnResult`: `Copy` errors, no `std::error::Error`. |
| `parser::cbor` | Bounded CBOR primitives: lengths, depth-limited skipping. |
| `parser::primary_block` | RFC 9171 primary block (8–11 element array) plus legacy map format; `ParsedBundleHeader::rfc_array` distinguishes them. |
| `parser::extension_blocks` | Canonical blocks (Payload=1, Previous Node=6, Bundle Age=7, Hop Count=10) and age/hop validation. |
| `processor::state_machine` | RFC 9171 policy: expiry, lifetime, Bundle Age, Hop Count, deletion flags, single/last payload. |
| `processor::fragmentation` | `ReassemblySlot` (ranges/duplicates) and `AduReassembler`: end-to-end ADU reconstruction from real BPv7 fragments, bundle identity, arbitrary order and merged overlaps. `ingest_bundle()` validates and reassembles; `ingest_payload()` accepts BCB-decrypted payload. |
| `processor::pipeline` | `IngestionPipeline`: validate → reassemble → interval selector or multi-hop CGR graph → static complete-bundle queue → WAL. A completed fragment is delivered to the application (`StoreLocal`), never forwarded as a loose fragment. Decisions: `ForwardNextHop`, `StoreLocal`, `StoredPendingForward`, `PersistedToWal`, `DropBackpressure`. |
| `routing::interval_tree` | Single-hop `CgrIntervalTree<const CAP>` selector with EAT lookup; overlaps prefer the longest remaining window. |
| `routing::cgr` | `ContactGraph<const CONTACTS, const NODES>`: allocation-free static multi-hop CGR, time-dependent Dijkstra, future-contact waiting, alternate paths and EAT first-hop selection. |
| `storage::ring_buffer` | `LockFreeRingBuffer<const SIZE>` SPSC, 64-byte aligned. |
| `storage::outbound` | `OutboundBundleQueue<SLOTS, MAX_BUNDLE_SIZE>`: static FIFO with frame `[next_hop u64 LE | len u16 LE | complete BPv7 bundle]`; pending entries are hidden until `mark_last_persisted()`. |
| `storage::crc32c` | Table-free CRC32C (Castagnoli), chunked (WAL integrity, not BPSec). |
| `storage::wal` | `DirectWal<const PAGES>`: one record per 4096-byte page, 28-byte `WalEnvelope` with `b"WE\x01"` magic, 128-bit `bundle_uid` and `Pending` / `Delivered` / `PendingRoute` states; `append_record()`, `append_bundle()`, compact tombstones, `scan_wal_ring()` and `scan_forwarding_wal_ring()` (16-sector ring with a single 4 KiB buffer, rejects records without an envelope). |
| `storage::disk_sink` | `DiskBlockStore<const MAX_PAGES>` and WAL `recover()` on disk. |
| `bpsec` | BIB type 11 with RFC 9172 ASB and RFC 9173 `BIB-HMAC-SHA2=1` (SHA variant 5, HMAC 256/256); §3.7 IPPT, allocation-free `attach()` / `verify()` behind the `bpsec` feature. |
| `bpsec::bcb` | BCB type 12 with `BCB-AES-GCM` (RFC 9173 §4): A128GCM/A256GCM, 128-bit tag, scopes 0x00/0x01, official Appendix A.2 vector, allocation-free `attach()` / `decrypt()` behind feature `bcb`. `verify_bib_then_decrypt()` chains BIB→BCB at the acceptor. |
| `cla::udp` | `UdpFrameBuffer<const MAX_FRAME_SIZE>` without heap. |
| `cla::serial` | `SerialFraming<const RX, const TX>` with COBS (`0x00` delimiter) for UART/RS-485. |
| `cla::reliable` | `ReliableSerialCla` over COBS: `[type|seq u16]` header, Stop-and-Wait ARQ with injected timeout, `QueueFull` on in-flight frame, deferred ACK/NACK (`commit_rx_ack()` / `reject_rx_nack()`), `max_retries` and `reset_transport()` which preserves the sequence window. |
| `telemetry::metrics` | Atomic counters and latency (`snapshot()`, `reset()`). |

### Architecture

```mermaid
flowchart LR
    UDP[UDP / UART CLA] --> F[COBS / frame buffer]
    ARQ[ReliableSerialCla<br/>Stop-and-Wait ACK/NACK] --> F
    F --> CBOR[Zero-copy CBOR parser]
    CBOR --> BCB{BPSec BCB-AES-GCM<br/>RFC 9173 §4 / vector A.2}
    BCB -->|bad tag| DROP[Dropped before enqueue]
    BCB -->|valid| BIB{BPSec BIB-HMAC-SHA2<br/>RFC 9172 ASB / RFC 9173 §3.7<br/>Scope Flags = 1}
    BIB -->|invalid| DROP
    BIB -->|valid| SM[RFC 9171 state machine]
    SM --> R[ADU reassembly / interval selector<br/>or multi-hop CGR ContactGraph]
    R -->|contact available| Q[OutboundBundleQueue<br/>complete BPv7 + next_hop]
    R -->|no contact / full queue| WAL
    Q --> WAL[WAL: 28-byte WalEnvelope<br/>128-bit bundle_uid + CRC32C]
    WAL --> RING[16-sector ring<br/>scan_wal_ring]
    RING -->|Pending with route: boot re-injection| Q
    RING -->|PendingRoute: re-evaluate contacts| R
    RING -->|Delivered: compact tombstone by UID| SKIP[Skipped in replay]
```

### Minimal usage

```rust
use dtn_core::processor::state_machine::{BundleProcessor, ProcessStatus};

let bundle = [
    0x9f, 0x88, 0x07, 0x00, 0x00,
    0x82, 0x01, 0x00, 0x82, 0x01, 0x00, 0x82, 0x01, 0x00,
    0x82, 0x00, 0x01, 0x19, 0xea, 0x60,
    0x85, 0x01, 0x01, 0x00, 0x00, 0x41, 0x58, 0xff,
];
let result = BundleProcessor::process_bundle(&bundle, 1_000, None);
assert_eq!(result.status, ProcessStatus::Accepted);
```

### Verification

```fish
cargo test --lib                  # 121 unit tests
cargo test --bins                 # binaries (1 test in dtn-cli)
cargo test                        # integration (7) + doctests (15)
cargo +nightly miri test --lib    # provenance / data races (121 tests)
cargo bench --no-run              # compile all benchmarks
cargo doc --no-deps               # docs without warnings
```

> Verified in this revision: `cargo test` passes with 121 unit tests,
> 7 integration tests (2 chaos + 1 stress + 4 multi-node topology) and 15
> doctests, with **0 errors and 0 warnings**. Full traceability and the pending
> hardware gates are in [`docs/TRL_EVIDENCE_PLAN.md`](docs/TRL_EVIDENCE_PLAN.md).

For performance benchmarks:

```fish
cargo bench --bench pipeline_bench
```

### ESP32 and `no_std` deployment

[`examples/esp32_node.rs`](examples/esp32_node.rs) demonstrates a low-SRAM
configuration (COBS 256+256 B, outbound queue 4 x 256 B, 128-byte ADU,
1-page WAL) and runs on the host with:

```fish
cargo run --example esp32_node
```

For real ESP32 firmware:

1. Add `dtn-core` as a dependency of an `esp-hal` / `esp-idf-sys` crate.
2. Select the target: `xtensa-esp32-espidf` (classic ESP32) or
   `riscv32imc-esp-espidf` (ESP32-C3/C6). Install it with
   `rustup target add <target>` and use `espup` for the Xtensa toolchain.
3. Call `IngestionPipeline::ingest_and_route` from a high-priority task, feed
   `SerialFraming::push_byte` from the UART ISR and hand the complete
   `OutboundBundleQueue::front_parts()` bundle to the CLA.
4. Tune the const generics to the available SRAM. The example stays under 5 KB
   in caller-owned buffers (4 slots x 256 B outbound queue); the 4096-byte WAL
   page dominates the budget. Those arrays are stack/caller temporaries, **not
   static `.bss`/`.data`**; the crate declares no large `static` buffers.
5. On boards without 4096 contiguous bytes, reduce the WAL to 0 pages and use
   the `DiskBlockStore` fallback or increase the RTOS heap.

An RV32 bare-metal example is also included:

```fish
cargo build --release --target riscv32imc-unknown-none-elf --features rv32-sim --example rv32_sim
```

### Chaos injection

```fish
cargo run --bin dtnd
cargo run --bin chaos_injector -- --target 127.0.0.1:4556 --interval-ms 50 --count 500
cargo test --test chaos_matrix -- --nocapture
```

The matrix covers valid, expired, missing-payload, truncated, bit-flipped,
noisy and short stress batches. "NASA-style" refers to fault-injection
practice; it is not a certification or radiation-test equivalence.

### Limitations and roadmap

- BPSec: BIB (RFC 9172/9173 §3) and BCB-AES-GCM (RFC 9173 §4, Appendix A.2
  vector) are implemented. BCB supports one target (payload), A128GCM/A256GCM,
  a 128-bit tag and scopes 0x00/0x01; **no** AES Key Wrap (parameter 3),
  multi-target support or key exchange. Keys/IVs come from local policy, which
  RFC 9173 §4.5 permits. WAL CRC32C is **not** a BPSec context.
- End-to-end reassembly is implemented (`AduReassembler`): overlaps are merged
  and arbitrary order is accepted; a complete ADU is handed to the application
  (`StoreLocal`) and never forwarded as a loose fragment.
- Multi-hop CGR is implemented over a static contact plan with EAT and alternate
  paths. TLE-derived dynamic plans and atomic in-flight reload remain future
  work (TRL 7).
- RX ACK is explicit: the firmware must call `commit_rx_ack()` only after the
  bundle is accepted and the Flash page is verified. Calling it earlier would
  announce unverified durability.
- TCP, BLE and LoRa are future work (UDP and UART/COBS are available).
- `LockFreeRingBuffer` is SPSC; forwarding uses the static, single
  producer/consumer `OutboundBundleQueue` in the firmware super-loop.
- `DirectWal::append` rejects records larger than one page instead of splitting
  them, so a partially written record is never reported as durable.

### What cannot be demonstrated with the current hardware (1× ESP32)

Even though `dtn-core` is TRL 5 in software and the
[`../dtn-esp32-node`](../dtn-esp32-node) firmware now uses `AduReassembler`,
`ContactGraph` and BIB→BCB, a single board cannot close:

- **Physical 3+ node topology:** `emu/testbed_topology.sh` is a 3-process UDP
  host smoke test, not a forwarding chain between ESP32 boards.
- **Real multi-hop and LoRa:** no SX1262 radios and no second/third node.
- **Binary interoperability** with `dtn7-rs` / `ION-DTN`: no binaries or captures
  from another DTN stack.
- **Metrics for the migrated revision:** the firmware compiles but still needs
  flashing and measurement of SRAM, power, BCB/ADU/CGR latency and image size.
- **Real key management:** BCB uses demo keys/IVs; no KMS or rotation.
- **Space-grade robustness:** watchdog/FDIR, A/B boot, FRAM/ECC, SEU injection
  and TVAC.
- **Flight:** balloon/CubeSat, TLE-driven plans, ECSS/NASA qualification,
  EMC/EMI and flight heritage.

### Technology Readiness Roadmap (TRL 4 -> TRL 9)

Current status: **TRL 5 in software** (host-integrated subsystem verified with a 3-node UDP topology, ADU reassembly, multi-hop CGR, BCB+BIB and WAL replay). The `dtn-esp32-node` firmware has migrated to those APIs. **Formal TRL 5 closure is still pending**: no physical 3+ ESP32/LoRa topology and no binary interoperability with `dtn7-rs`/`ION-DTN`; see [`docs/TRL_EVIDENCE_PLAN.md`](docs/TRL_EVIDENCE_PLAN.md).

- [x] **TRL 4 — Component validation in laboratory:** BPv7 parser (RFC 9171), BPSec BIB-HMAC-SHA2 (RFC 9172/9173), 16-sector WAL ring with read-back, Stop-and-Wait ARQ over COBS and hardware verification (`139,312 B`, `752 us`).
- [x] **TRL 5 (software) — Integrated subsystem:** End-to-end multi-fragment reassembly, multi-hop CGR, BCB-AES-GCM with RFC 9173 A.2 KAT, BIB→BCB at the acceptor, 3-node host store-and-forward and WAL replay. Evidence: `cargo test --test multinode_topology` (1→2→3 chain) and `bash emu/testbed_topology.sh` (3-process ingestion/WAL smoke test).
- [ ] **TRL 5 (formal closure) — Relevant environment:** **Physical** multi-node topology (3+ ESP32 over UART2 / LoRa SX1262) and binary interoperability with `dtn7-rs`/`ION-DTN`. Open gate: only ESP32 boards are available; no SX1262 radios or interop binaries.
- [ ] **TRL 6 — Prototype demonstration in relevant environment:** Port to ECC/FRAM MCU or radiation-tolerant RISC-V (NOEL-V/LEON3), hardware Watchdog/FDIR with A/B partitions, thermal-vacuum (TVAC) testing and SEU memory fault injection.
- [ ] **TRL 7 — System prototype demonstration in space environment:** Integration into CubeSat/PocketQube platform or stratospheric balloon (`> 30 km`) with dynamic TLE-driven contact plans.
- [ ] **TRL 8 — Flight-qualified system:** Flight software qualification (ECSS-E-ST-40C / NASA-STD-8739.8), EMC/EMI testing with flight transceiver and FlatSat/Flight Model end-to-end verification.
- [ ] **TRL 9 — Flight-proven mission operations:** Continuous nominal operation in orbit or deep space with validated telemetry and Flight Heritage accreditation.

### License

MIT or Apache-2.0, at the user's choice. See [LICENSE-MIT](LICENSE-MIT) and
[LICENSE-APACHE](LICENSE-APACHE).
