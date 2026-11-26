# Orle Pad

Job escrow and ERC-8004 work reputation for Orle Agent. A client funds a job, a provider accepts and submits the work, and a fixed evaluator or evaluator pool settles the job. The work record SDK reconstructs completed and disputed work from contract events.

The protocol integrates with [Orle Core](https://github.com/paidbeam/orle-core). [Orle Swap](https://github.com/paidbeam/orle-swap) supplies the trading and token lock components.

## Build from source

```sh
git clone --recurse-submodules https://github.com/paidbeam/orle-pad.git
cd orle-pad
forge build
forge test --no-match-path '**/*.fork.t.sol'
npm --prefix record ci
npm --prefix record run typecheck
npm --prefix record test
```

The escrow takes its settlement token, treasury and fee sink as constructor arguments. The work record CLI expects an operator's deployment record in `ORLE_RECORD_DEPLOYMENT` and RPC access in `OSTRA_RECORD_RPC_URL` or `OSTRA_RECORD_RPC_URL_FILE`. The writer requires its own key file. This source repository has no Orle deployment configured.

## Source and license

Adapted from [the MIT-licensed job escrow and work record at commit `61d8485`](https://github.com/ostraagent/ostrapad/tree/61d8485a2807164dff6bd392ebc0033c53ceb4d9). See [LICENSE](LICENSE).
