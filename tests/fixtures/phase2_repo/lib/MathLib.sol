// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

library MathLib {
    function addFee(uint256 amount, uint256 fee) internal pure returns (uint256) {
        return amount + fee;
    }
}
