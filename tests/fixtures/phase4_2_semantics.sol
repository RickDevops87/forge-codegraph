// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * Phase 4.2 Semantic Test Fixture
 *
 * This fixture contains unambiguous examples of:
 * - ENTRYPOINT: externally reachable functions
 * - INTERNAL_CALL: function calls within the same contract
 * - TRANSFERS_VALUE: functions that send native ETH externally
 */

// === ENTRYPOINT EXAMPLES ===

contract EntryPointExamples {
    // PUBLIC functions - ENTRYPOINT
    function publicFunc() public {
    }

    // EXTERNAL functions - ENTRYPOINT
    function externalFunc() external {
    }

    // CONSTRUCTOR - ENTRYPOINT
    constructor() {
    }

    // RECEIVE() - ENTRYPOINT
    receive() external payable {
    }

    // FALLBACK() - ENTRYPOINT
    fallback() external payable {
    }

    // NOT ENTRYPOINT: internal function
    function internalFunc() internal {
    }

    // NOT ENTRYPOINT: private function
    function privateFunc() private {
    }
}

// === INTERNAL_CALL EXAMPLES ===

contract InternalCallExamples {
    // DIRECT internal call
    function caller() public {
        callee();  // INTERNAL_CALL
    }

    function callee() internal {
    }

    // MULTIPLE internal calls
    function multiCaller() public {
        helper1();  // INTERNAL_CALL
        helper2();  // INTERNAL_CALL
    }

    function helper1() internal {
    }

    function helper2() internal {
    }

    // INHERITED internal call
    function inheritedCaller() public {
        inheritedCallee();  // INTERNAL_CALL (if inheritance supported)
    }

    function inheritedCallee() internal {
    }

    // NOT INTERNAL_CALL: external call
    function externalCaller() public {
        EntryPointExamples externalContract = new EntryPointExamples();
        externalContract.publicFunc();  // EXTERNAL_CALL, not INTERNAL_CALL
    }

    // NOT INTERNAL_CALL: low-level call
    function lowLevelCaller() public {
        (bool success,) = address(0).call("");
        // EXTERNAL_CALL via call, not INTERNAL_CALL
    }
}

// === TRANSFERS_VALUE EXAMPLES ===

contract TransferValueExamples {
    // LOW-LEVEL CALL WITH VALUE - TRANSFERS_VALUE
    function lowLevelCallWithValue(address payable target, uint256 amount) public {
        (bool success,) = target.call{value: amount}("");  // TRANSFERS_VALUE
        require(success, "call failed");
    }

    // TRANSFER - TRANSFERS_VALUE
    function transfer(address payable target, uint256 amount) public {
        target.transfer(amount);  // TRANSFERS_VALUE
    }

    // SEND - TRANSFERS_VALUE
    function send(address payable target, uint256 amount) public {
        target.send(amount);  // TRANSFERS_VALUE
    }

    // NOT TRANSFERS_VALUE: ordinary call (no value)
    function ordinaryCall(address target) public {
        (bool success,) = target.call("");  // EXTERNAL_CALL, not TRANSFERS_VALUE
        require(success);
    }

    // NOT TRANSFERS_VALUE: delegatecall (no native value)
    function delegatecallNoValue(address target, bytes calldata data) public {
        (bool success, bytes memory result) = target.delegatecall(data);  // DELEGATECALLS_TO, not TRANSFERS_VALUE
        require(success);
    }

    // NOT TRANSFERS_VALUE: staticcall (read-only)
    function staticcall(address target, bytes calldata data) public returns (bytes memory) {
        (bool success, bytes memory result) = target.staticcall(data);  // EXTERNAL_CALL, not TRANSFERS_VALUE
        require(success);
        return result;
    }

    // NOT TRANSFERS_VALUE: ordinary arithmetic
    function ordinaryMath(uint256 a, uint256 b) public pure returns (uint256) {
        return a + b;  // No value transfer
    }
}

// === BASE CONTRACT FOR INHERITANCE TESTING ===

contract BaseContract {
    function baseInternal() internal {
    }
}

contract InheritedContract is BaseContract {
    function caller() public {
        baseInternal();  // INTERNAL_CALL (if inheritance resolution works)
    }
}