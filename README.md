# ETH Tx Signer

Sign Ethereum transactions fully offline: EIP-1559 by default, legacy EIP-155 with a flag. RLP and Keccak-256 implemented from spec; broadcast-ready raw hex out.

Standard library only. Offline. No dependencies.

## Install

```bash
pip install git+https://github.com/deyman12/eth-tx-signer.git
```

## Usage

```bash
eth-tx-signer --nonce 9 --to 0x3535353535353535353535353535353535353535 \
  --value-eth 0.1 --max-fee-gwei 30 --priority-gwei 1
eth-tx-signer --legacy --nonce 9 --to 0x3535... --value-eth 0.1
```

## Notes

- The sender address is printed before the signed hex: if it is not yours, stop.
- Nonce, gas, and fees are yours to supply from a node or explorer; this tool never touches the network.

## License

MIT
