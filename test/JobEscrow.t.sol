// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {Test} from "forge-std/Test.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {OstraPad} from "../src/OstraPad.sol";

contract JobToken is ERC20 {
    constructor() ERC20("Local Job Dollar", "JOB") {
        _mint(msg.sender, 5_000_000);
    }

    function decimals() public pure override returns (uint8) {
        return 6;
    }
}

contract JobEscrowTest is Test {
    function testFundAcceptSubmitAndSettleWithAnIndependentToken() public {
        JobToken token = new JobToken();
        address provider = makeAddr("provider");
        address treasury = makeAddr("treasury");
        address burnSink = makeAddr("burn sink");
        OstraPad pad = new OstraPad(address(token), treasury, burnSink);
        uint256 budget = 2_000_000;
        token.approve(address(pad), budget);
        bytes32 id = pad.create(OstraPad.Terms({
            client: address(this),
            provider: provider,
            evaluator: address(this),
            budget: budget,
            description: keccak256("job brief"),
            clientCommit: bytes32(0),
            salt: bytes32(uint256(1))
        }));
        assertEq(token.balanceOf(address(pad)), budget);

        vm.startPrank(provider);
        pad.accept(id, bytes32(0));
        pad.submit(id, keccak256("job delivery"));
        vm.stopPrank();
        pad.decide(id, true, keccak256("approved"));

        uint256 fee = budget * pad.PLATFORM_FEE_BPS() / 10_000;
        assertEq(token.balanceOf(provider), budget - fee);
        assertEq(token.balanceOf(treasury) + token.balanceOf(burnSink), fee);
        assertEq(token.balanceOf(address(pad)), 0);
    }
}
