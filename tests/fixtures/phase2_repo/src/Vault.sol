// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MathLib} from "@lib/MathLib.sol";
import {BaseVault} from "./BaseVault.sol";
import {IVault} from "./IVault.sol";

contract Vault is BaseVault, IVault {
    using MathLib for uint256;

    mapping(address => uint256) private balances;
    IVault public remote;
    uint256 public fee;

    error RemoteNotSet();

    constructor(address initialOwner) BaseVault(initialOwner) {}

    function setRemote(IVault nextRemote) external onlyOwner {
        remote = nextRemote;
    }

    function setFee(uint256 nextFee) external onlyOwner {
        fee = nextFee;
    }

    function deposit(uint256 amount) external override {
        if (amount == 0) revert ZeroAmount();
        balances[msg.sender] = _credit(balances[msg.sender], amount);
        emit Deposited(msg.sender, amount);
    }

    function forwardDeposit(uint256 amount) external {
        if (address(remote) == address(0)) revert RemoteNotSet();
        remote.deposit(amount);
    }

    function balanceOf(address account) external view override returns (uint256) {
        return balances[account];
    }

    function _credit(uint256 current, uint256 amount) internal view returns (uint256) {
        return current.addFee(amount + fee);
    }
}
