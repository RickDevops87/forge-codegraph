// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// === PHASE 4 EXECUTION FIXTURES ===

interface IRemote {
    function ping(uint256 value) external returns (bool);
}

interface IUpdatable {
    function upgradeTo(address _newImplementation) external;
}

contract SimpleToken {
    mapping(address => uint256) public balanceOf;

    function transfer(address recipient, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[recipient] += amount;
        return true;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        return true;
    }
}

// Base contract for inheritance testing
contract BaseVault {
    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setOwner(address _owner) public virtual onlyOwner {
        owner = _owner;
    }
}

// Proxy implementation contract
contract ImplementationA {
    uint256 public value;

    function setValue(uint256 _value) public {
        value = _value;
    }
}

contract ImplementationB {
    uint256 public value;
    string public name;

    function setValue(uint256 _value) public {
        value = _value;
    }

    function setName(string memory _name) public {
        name = _name;
    }
}

// Main vault contract with various patterns
contract Vault is BaseVault, IUpdatable {
    SimpleToken public token;
    mapping(address => mapping(address => uint256)) public allowance;
    address public proxyAdmin;
    address public immutable implementation;

    // Events for value tracking
    event Deposited(address indexed sender, uint256 amount);
    event Withdrawn(address indexed recipient, uint256 amount);
    event TransferredToken(address indexed token, address indexed from, address indexed to, uint256 amount);

    // State transitions
    enum State { Idle, Active, Emergency }
    State public currentState;

    // Modifier-based guards
    modifier onlyAdmin() {
        require(msg.sender == proxyAdmin, "not admin");
        _;
    }

    modifier whenActive() {
        require(currentState == State.Active, "not active");
        _;
    }

    constructor(address _token, address _proxyAdmin, address _initialImplementation) {
        token = SimpleToken(_token);
        proxyAdmin = _proxyAdmin;
        implementation = _initialImplementation;
        currentState = State.Active;
    }

    // VALUE: Receive native ETH
    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    // VALUE: Payable function receiving ETH
    function deposit() external payable whenActive {
        require(msg.value > 0, "no value");
        emit Deposited(msg.sender, msg.value);
    }

    // VALUE: Transfer native ETH
    function withdraw(address payable recipient, uint256 amount) external onlyOwner whenActive {
        require(address(this).balance >= amount, "insufficient");
        (bool success,) = recipient.call{value: amount}("");
        require(success, "transfer failed");
        emit Withdrawn(recipient, amount);
    }

    // VALUE: Token transfer
    function transferToken(address recipient, uint256 amount) external onlyOwner {
        require(token.transfer(recipient, amount), "token transfer failed");
        emit TransferredToken(address(token), address(this), recipient, amount);
    }

    // EXECUTION: Internal call
    function internalTransfer(address recipient, uint256 amount) internal {
        token.transfer(recipient, amount);
    }

    // EXECUTION: Call through storage
    function callRemote(address _remote, uint256 value) external onlyOwner returns (bool) {
        IRemote remote = IRemote(_remote);
        return remote.ping(value);
    }

    // EXECUTION: Delegatecall
    function executeOnDelegate(address _impl, bytes calldata data) external onlyAdmin whenActive returns (bytes memory) {
        (bool success, bytes memory result) = _impl.delegatecall(data);
        require(success, "delegatecall failed");
        return result;
    }

    // EXECUTION: Low-level call with value
    function lowLevelCallWithValue(address payable target, uint256 value, bytes calldata data) external onlyAdmin {
        (bool success,) = target.call{value: value}(data);
        require(success, "call failed");
    }

    // SECURITY: Authorization check via require
    function adminAction() external onlyAdmin {
        // Admin-only logic
    }

    // SECURITY: Multiple guards
    function privilegedAction() external onlyOwner onlyAdmin {
        // Requires both owner and admin
    }

    // UPGRADEABILITY: Upgrade implementation
    function upgradeTo(address _newImplementation) external override onlyAdmin {
        require(_newImplementation != address(0), "invalid address");
        // Note: In a real proxy, this would trigger the upgrade mechanism
        // Here we just track it as a relationship
    }

    // UPGRADEABILITY: Set admin
    function setAdmin(address _newAdmin) external onlyOwner {
        proxyAdmin = _newAdmin;
    }

    // STATE: Multi-step state transition
    function emergencyShutdown() external onlyOwner {
        currentState = State.Emergency;
    }

    function resumeOperations() external onlyOwner {
        currentState = State.Idle;
        currentState = State.Active;
    }

    // CALLBACK pattern (simulated through external call chain)
    function chainCall(address _target, uint256 value) external payable onlyOwner {
        (bool success,) = _target.call{value: value}("");
        require(success, "chain call failed");
    }
}

// Proxy contract for testing PROXY/IMPLEMENTATION relationships
contract Proxy {
    address public implementation;
    address public immutable admin;

    event Upgraded(address indexed implementation);

    constructor(address _admin, address _implementation) {
        admin = _admin;
        implementation = _implementation;
    }

    function upgradeTo(address _newImplementation) external {
        require(msg.sender == admin, "only admin");
        require(_newImplementation != address(0), "invalid address");
        address oldImpl = implementation;
        implementation = _newImplementation;
        emit Upgraded(_newImplementation);
    }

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
}

// Lib with library functions
library MathLib {
    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        return a + b;
    }

    function multiply(uint256 a, uint256 b) internal pure returns (uint256) {
        return a * b;
    }
}

// Contract using library
contract Calculator {
    using MathLib for uint256;

    uint256 public result;

    function calculate(uint256 a, uint256 b) public {
        result = MathLib.add(a, b);
        result = MathLib.multiply(result, 2);
    }

    function addToResult(uint256 value) public {
        result += value;
    }
}
