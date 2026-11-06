// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vault} from "../src/Vault.sol";

contract VaultHarness is Vault {
    constructor() Vault(address(this)) {}
}
