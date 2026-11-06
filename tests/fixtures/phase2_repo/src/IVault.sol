// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IVault {
    event Deposited(address indexed account, uint256 amount);

    error ZeroAmount();

    function deposit(uint256 amount) external;
    function balanceOf(address account) external view returns (uint256);
}
