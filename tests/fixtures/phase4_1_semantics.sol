// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * Phase 4.1 Semantic Test Fixture
 *
 * This fixture contains unambiguous examples of:
 * - STATE_TRANSITION: enum state machine transitions
 * - ACCOUNTING_OPERATION: balance/accounting updates
 * - IMPLEMENTATION: resolved implementation references
 * - PROXY: actual proxy pattern with delegatecall
 */

// === STATE_TRANSITION EXAMPLES ===

contract StateMachine {
    enum State { Idle, Active, Paused, Emergency }
    State public currentState;

    // STATE_TRANSITION: explicit enum state change
    function activate() external {
        require(currentState == State.Idle, "not idle");
        currentState = State.Active;
    }

    function pause() external {
        require(currentState == State.Active, "not active");
        currentState = State.Paused;
    }

    function emergencyStop() external {
        currentState = State.Emergency;
    }

    // NOT a STATE_TRANSITION: ordinary state write
    function setConfig(uint256 config) external {
        // This is just a state write to a uint256, not an enum transition
    }
}

// === ACCOUNTING_OPERATION EXAMPLES ===

contract TokenAccounting {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    // ACCOUNTING_OPERATION: explicit balance update
    function mint(address recipient, uint256 amount) external {
        balances[recipient] += amount;
        totalSupply += amount;
    }

    // ACCOUNTING_OPERATION: balance decrement
    function burn(uint256 amount) external {
        balances[msg.sender] -= amount;
        totalSupply -= amount;
    }

    // ACCOUNTING_OPERATION: transfer with balance checks
    function transfer(address recipient, uint256 amount) external {
        require(balances[msg.sender] >= amount, "insufficient balance");
        balances[msg.sender] -= amount;
        balances[recipient] += amount;
    }

    // NOT an accounting operation: ordinary arithmetic
    function simpleMath(uint256 a, uint256 b) external pure returns (uint256) {
        return a + b;
    }
}

// === PROXY AND IMPLEMENTATION EXAMPLES ===

// Base implementation contract
contract LogicV1 {
    address public owner;
    uint256 public value;

    function setValue(uint256 newValue) public {
        value = newValue;
    }

    function getValue() public view returns (uint256) {
        return value;
    }
}

// Proxy contract with actual delegatecall pattern
contract Proxy {
    address public implementation;
    address public immutable admin;

    event Upgraded(address indexed newImplementation);

    constructor(address _admin, address _initialImplementation) {
        admin = _admin;
        implementation = _initialImplementation;
    }

    // PROXY: actual delegatecall fallback pattern
    fallback() external payable {
        address impl = implementation;
        require(impl != address(0), "no implementation");
        assembly {
            calldatacopy(0, 0, calldatasize())
            let result := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch result
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }

    // UPGRADES_TO: upgrade function
    function upgradeTo(address _newImplementation) external {
        require(msg.sender == admin, "only admin");
        require(_newImplementation != address(0), "invalid address");
        address oldImpl = implementation;
        implementation = _newImplementation;
        emit Upgraded(_newImplementation);
    }
}

// NOT a proxy - just happens to have proxy-related names
contract ProxyLikeName {
    address proxy;  // Variable named proxy but not a proxy contract
    LogicV1 implementation;  // Variable named implementation but not using it in a proxy pattern

    function something() public {
        // No delegatecall, no proxy semantics
    }
}