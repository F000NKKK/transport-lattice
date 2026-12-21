<div align="center">

<a id="top"></a>

# 🚚 Transport Lattice

### Заимствованные транспортные кодеки и нативные сокеты

[![CI](https://github.com/F000NKKK/transport-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/transport-lattice/actions/workflows/ci.yml)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024-orange.svg)](Cargo.toml)

🇺🇸 [English](README.md) | 🇷🇺 **Русский**

[Архитектура](ARCHITECTURE.md) • [Исходники](crates/) • [Разработка](#-разработка)

</div>

---

## 📖 Обзор

Типизированные транспортные протоколы и независимые от исполнителя интерфейсы
сокетов. Есть структурные TCP/UDP-парсеры, диапазоны портов и асинхронные контракты
провайдеров. Нативные Linux, Windows и macOS работают с системными TCP/UDP-сокетами
через Async Lattice и различают усечение датаграмм. Общие функции контрольных сумм используют IP Lattice 0.1.0 и поддерживают
сегментированные данные без объединения буферов. Собственные транспортные
машины состояний пока не реализованы.
`tcp::TcpSegment<B>` и `udp::UdpDatagram<B>` сохраняют исходного владельца
памяти, заимствуют существующие представления и возвращают владельца при
ошибке. Конкретный аллокатор или рантайм не требуется.

Transport использует опубликованный Async Lattice 0.5.0 из crates.io;
точная версия закреплена для единой идентичности типов runtime.

Для многопоточной работы выберите поток из Async Lattice ThreadPoolHandle
и передайте его реактор в NativeProvider. Связанные сокетные задачи
запускайте через RuntimeHandle того же потока.

При записи в нативный TCP срезы передаются в ОС по порядку через общий
интерфейс Async Lattice. При частичной записи общий помощник сдвигает
границы срезов и дописывает остаток без объединения данных в буфер.

## Быстрый старт

```rust
use transport_lattice::model::PortRange;

let ports = PortRange::new(1024, 65535).unwrap();
assert!(ports.contains(8080));
```

## 🛠️ Разработка

```sh
cargo check --workspace
cargo test --workspace
```

Матрица поддерживаемых фич описана в архитектуре и CI репозитория.
