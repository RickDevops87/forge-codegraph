// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

abstract contract BaseVault {
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    constructor(address initialOwner) {
        owner = initialOwner;
    }
}
