// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title Wrapped ANAXR (wANX) — 1:1 ERC-20 bridge token for free DEX trading (Uniswap / PancakeSwap / Base)
contract WrappedANAXR {
    string public constant name = "Wrapped ANAXR";
    string public constant symbol = "wANX";
    uint8 public constant decimals = 8; // Matches ANX (1 ANX = 100,000,000 base units)
    uint256 public constant MAX_SUPPLY = 21_000_000 * 10**8;

    address public owner;
    uint256 public totalSupply;

    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);
    event MintFromANX(address indexed to, uint256 amount, string anxTxid);
    event BurnToANX(address indexed from, uint256 amount, string anxAddress);

    modifier onlyOwner() {
        require(msg.sender == owner, "Only custodian");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function transfer(address to, uint256 value) external returns (bool) {
        require(balanceOf[msg.sender] >= value, "Insufficient balance");
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }

    function approve(address spender, uint256 value) external returns (bool) {
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    function transferFrom(address from, address to, uint256 value) external returns (bool) {
        require(balanceOf[from] >= value, "Insufficient balance");
        require(allowance[from][msg.sender] >= value, "Insufficient allowance");
        allowance[from][msg.sender] -= value;
        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value);
        return true;
    }

    /// @notice Mint wANX 1:1 after locking native ANX on the ANAXR chain
    function mint(address to, uint256 amount, string calldata anxTxid) external onlyOwner {
        require(totalSupply + amount <= MAX_SUPPLY, "Exceeds 21M ANX cap");
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
        emit MintFromANX(to, amount, anxTxid);
    }

    /// @notice Burn wANX to redeem native ANX on the ANAXR chain
    function burnForANX(uint256 amount, string calldata anxAddress) external {
        require(balanceOf[msg.sender] >= amount, "Insufficient balance");
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
        emit Transfer(msg.sender, address(0), amount);
        emit BurnToANX(msg.sender, amount, anxAddress);
    }
}
