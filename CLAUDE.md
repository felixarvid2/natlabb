# Att arbeta i det här repot

Nätlabb är ett Rust-program (egui) som bygger riktiga virtuella nät i Linux. Se README.md.

- Kör `cargo test` och `cargo clippy --all-targets` före varje commit.
- Programmet ändrar datorns nät som root. Städa alltid efter riktiga tester (`ip netns list`, `ovs-vsctl list-br`).
- All text i programmet och dokumentationen är på svenska.
- Stående godkännande från användaren: när kontrollerna går igenom, merga pull requesten till `main`
  (merge commit) utan att fråga först.
