// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Vault} from "../src/Vault.sol";

contract DeployVaultScript {
    function create() external returns (Vault) {
        return new Vault(msg.sender);
    }
}
